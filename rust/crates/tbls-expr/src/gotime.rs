//! Port of the parts of Go's `time` package that expr's builtins and the
//! methods of `time.Time`, `time.Duration`, `time.Month`, `time.Weekday` and
//! `*time.Location` reach: the wall/ext/loc representation, calendar math,
//! `Format`/`Parse`, `ParseDuration`, `Duration.String`, TZif loading
//! (`LoadLocation` with the same sources and errors as Go on Unix, including
//! the tzdata Go embeds with the `timetzdata` build tag) and `Local`.

use crate::value::{VResult, panic};
use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

const HAS_MONOTONIC: u64 = 1 << 63;
const NSEC_MASK: u64 = (1 << 30) - 1;
const NSEC_SHIFT: u32 = 30;

const SECONDS_PER_MINUTE: i64 = 60;
const SECONDS_PER_HOUR: i64 = 60 * SECONDS_PER_MINUTE;
const SECONDS_PER_DAY: i64 = 24 * SECONDS_PER_HOUR;
const MARCH_THRU_DECEMBER: i64 = 31 + 30 + 31 + 30 + 31 + 31 + 30 + 31 + 30 + 31;
const ABSOLUTE_YEARS: i64 = 292_277_022_400;
// -(absoluteYears*365.2425 + marchThruDecember) * secondsPerDay
const ABSOLUTE_TO_INTERNAL: i64 =
    -((ABSOLUTE_YEARS * 3_652_425 / 10_000) + MARCH_THRU_DECEMBER) * SECONDS_PER_DAY;
const INTERNAL_TO_ABSOLUTE: i64 = -ABSOLUTE_TO_INTERNAL;
const UNIX_TO_INTERNAL: i64 = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * SECONDS_PER_DAY;
const INTERNAL_TO_UNIX: i64 = -UNIX_TO_INTERNAL;
const ABSOLUTE_TO_UNIX: i64 = ABSOLUTE_TO_INTERNAL + INTERNAL_TO_UNIX;
const WALL_TO_INTERNAL: i64 = (1884 * 365 + 1884 / 4 - 1884 / 100 + 1884 / 400) * SECONDS_PER_DAY;
const MIN_WALL: i64 = WALL_TO_INTERNAL;

const ALPHA: i64 = i64::MIN;
const OMEGA: i64 = i64::MAX;

pub const MIN_DURATION: i64 = i64::MIN;
pub const MAX_DURATION: i64 = i64::MAX;
pub const SECOND: i64 = 1_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    pub name: String,
    pub offset: i64,
    pub is_dst: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneTrans {
    pub when: i64,
    pub index: u8,
    pub isstd: bool,
    pub isutc: bool,
}

/// `time.Location`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Location {
    pub name: String,
    pub zone: Vec<Zone>,
    pub tx: Vec<ZoneTrans>,
    pub extend: String,
    pub cache_start: i64,
    pub cache_end: i64,
    /// `cacheZone` (a pointer in Go, into `zone` or separately allocated).
    pub cache_zone: Option<Zone>,
}

impl Location {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `reflect.DeepEqual` on two Locations.
    pub fn deep_eq(&self, o: &Location) -> bool {
        self == o
    }

    /// `fmt` `%v` of a `time.Location` struct value.
    pub fn fmt_struct(&self) -> VResult<String> {
        // `cacheZone` is a pointer: Go prints its address, this port a fixed placeholder
        // (class G of the decline inventory).
        let cache_zone = if self.cache_zone.is_some() {
            crate::value::PTR_PLACEHOLDER
        } else {
            "<nil>"
        };
        let zones: Vec<String> = self
            .zone
            .iter()
            .map(|z| format!("{{{} {} {}}}", z.name, z.offset, z.is_dst))
            .collect();
        let tx: Vec<String> = self
            .tx
            .iter()
            .map(|t| format!("{{{} {} {} {}}}", t.when, t.index, t.isstd, t.isutc))
            .collect();
        Ok(format!(
            "{{{} [{}] [{}] {} {} {} {cache_zone}}}",
            self.name,
            zones.join(" "),
            tx.join(" "),
            self.extend,
            self.cache_start,
            self.cache_end
        ))
    }

    /// `l.lookup(sec)`: (name, offset, start, end, isDST).
    pub fn lookup(&self, sec: i64) -> (String, i64, i64, i64, bool) {
        if self.zone.is_empty() {
            return ("UTC".into(), 0, ALPHA, OMEGA, false);
        }
        if let Some(z) = &self.cache_zone
            && self.cache_start <= sec
            && sec < self.cache_end
        {
            return (
                z.name.clone(),
                z.offset,
                self.cache_start,
                self.cache_end,
                z.is_dst,
            );
        }
        if self.tx.is_empty() || sec < self.tx[0].when {
            let z = &self.zone[self.lookup_first_zone()];
            let end = if self.tx.is_empty() {
                OMEGA
            } else {
                self.tx[0].when
            };
            return (z.name.clone(), z.offset, ALPHA, end, z.is_dst);
        }
        let tx = &self.tx;
        let mut end = OMEGA;
        let mut lo = 0usize;
        let mut hi = tx.len();
        while hi - lo > 1 {
            let m = (lo + hi) >> 1;
            let lim = tx[m].when;
            if sec < lim {
                end = lim;
                hi = m;
            } else {
                lo = m;
            }
        }
        let z = &self.zone[usize::from(tx[lo].index)];
        let start = tx[lo].when;
        if lo == tx.len() - 1
            && !self.extend.is_empty()
            && let Some(r) = tzset(&self.extend, start, sec)
        {
            return r;
        }
        (z.name.clone(), z.offset, start, end, z.is_dst)
    }

    fn lookup_first_zone(&self) -> usize {
        if !self.tx.iter().any(|t| t.index == 0) {
            return 0;
        }
        if let Some(t0) = self.tx.first()
            && self.zone[usize::from(t0.index)].is_dst
        {
            let mut zi = i64::from(t0.index) - 1;
            while zi >= 0 {
                if !self.zone[zi as usize].is_dst {
                    return zi as usize;
                }
                zi -= 1;
            }
        }
        for (zi, z) in self.zone.iter().enumerate() {
            if !z.is_dst {
                return zi;
            }
        }
        0
    }

    fn lookup_name(&self, name: &str, unix: i64) -> Option<i64> {
        for z in &self.zone {
            if z.name == name {
                let (nam, offset, ..) = self.lookup(unix - z.offset);
                if nam == z.name {
                    return Some(offset);
                }
            }
        }
        for z in &self.zone {
            if z.name == name {
                return Some(z.offset);
            }
        }
        None
    }
}

fn tzset(s: &str, last_tx_sec: i64, sec: i64) -> Option<(String, i64, i64, i64, bool)> {
    let (mut std_name, s) = tzset_name(s)?;
    let (std_offset, s) = tzset_offset(s)?;
    let mut std_offset = -std_offset;
    if s.is_empty() || s.starts_with(',') {
        return Some((std_name, std_offset, last_tx_sec, OMEGA, false));
    }
    let (mut dst_name, mut s) = tzset_name(s)?;
    let mut dst_offset;
    if s.is_empty() || s.starts_with(',') {
        dst_offset = std_offset + SECONDS_PER_HOUR;
    } else {
        let (o, rest) = tzset_offset(s)?;
        dst_offset = -o;
        s = rest;
    }
    let mut s: &str = if s.is_empty() { ",M3.2.0,M11.1.0" } else { s };
    if !s.starts_with(',') && !s.starts_with(';') {
        return None;
    }
    s = &s[1..];
    let (start_rule, rest) = tzset_rule(s)?;
    if !rest.starts_with(',') {
        return None;
    }
    let (end_rule, rest) = tzset_rule(&rest[1..])?;
    if !rest.is_empty() {
        return None;
    }
    // Go's int64 arithmetic wraps (a debug build would panic on the far ends of the range).
    let (year, yday) = abs_days_year_yday(abs_seconds_days(
        sec.wrapping_add(UNIX_TO_INTERNAL + INTERNAL_TO_ABSOLUTE) as u64,
    ));
    let ysec = (yday - 1) * SECONDS_PER_DAY + sec % SECONDS_PER_DAY;
    let ystart = sec.wrapping_sub(ysec);
    let mut start_sec = tzrule_time(year, &start_rule, std_offset);
    let mut end_sec = tzrule_time(year, &end_rule, dst_offset);
    let (mut dst_is_dst, mut std_is_dst) = (true, false);
    if end_sec < start_sec {
        std::mem::swap(&mut start_sec, &mut end_sec);
        std::mem::swap(&mut std_name, &mut dst_name);
        std::mem::swap(&mut std_offset, &mut dst_offset);
        std::mem::swap(&mut std_is_dst, &mut dst_is_dst);
    }
    if ysec < start_sec {
        Some((
            std_name,
            std_offset,
            ystart,
            start_sec.wrapping_add(ystart),
            std_is_dst,
        ))
    } else if ysec >= end_sec {
        Some((
            std_name,
            std_offset,
            end_sec.wrapping_add(ystart),
            ystart.wrapping_add(365 * SECONDS_PER_DAY),
            std_is_dst,
        ))
    } else {
        Some((
            dst_name,
            dst_offset,
            start_sec.wrapping_add(ystart),
            end_sec.wrapping_add(ystart),
            dst_is_dst,
        ))
    }
}

fn tzset_name(s: &str) -> Option<(String, &str)> {
    if s.is_empty() {
        return None;
    }
    if !s.starts_with('<') {
        for (i, r) in s.char_indices() {
            if matches!(r, '0'..='9' | ',' | '-' | '+') {
                if i < 3 {
                    return None;
                }
                return Some((s[..i].to_string(), &s[i..]));
            }
        }
        if s.len() < 3 {
            return None;
        }
        Some((s.to_string(), ""))
    } else {
        for (i, r) in s.char_indices() {
            if r == '>' {
                return Some((s[1..i].to_string(), &s[i + 1..]));
            }
        }
        None
    }
}

fn tzset_offset(s: &str) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut s = s;
    let mut neg = false;
    if let Some(r) = s.strip_prefix('+') {
        s = r;
    } else if let Some(r) = s.strip_prefix('-') {
        s = r;
        neg = true;
    }
    let (hours, rest) = tzset_num(s, 0, 24 * 7)?;
    s = rest;
    let mut off = hours * SECONDS_PER_HOUR;
    if !s.starts_with(':') {
        return Some((if neg { -off } else { off }, s));
    }
    let (mins, rest) = tzset_num(&s[1..], 0, 59)?;
    s = rest;
    off += mins * SECONDS_PER_MINUTE;
    if !s.starts_with(':') {
        return Some((if neg { -off } else { off }, s));
    }
    let (secs, rest) = tzset_num(&s[1..], 0, 59)?;
    off += secs;
    Some((if neg { -off } else { off }, rest))
}

enum RuleKind {
    Julian,
    Doy,
    MonthWeekDay,
}

struct Rule {
    kind: RuleKind,
    day: i64,
    week: i64,
    mon: i64,
    time: i64,
}

fn tzset_rule(s: &str) -> Option<(Rule, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut r = Rule {
        kind: RuleKind::Doy,
        day: 0,
        week: 0,
        mon: 0,
        time: 0,
    };
    let mut s = s;
    if let Some(rest) = s.strip_prefix('J') {
        let (jday, rest) = tzset_num(rest, 1, 365)?;
        r.kind = RuleKind::Julian;
        r.day = jday;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('M') {
        let (mon, rest) = tzset_num(rest, 1, 12)?;
        let rest = rest.strip_prefix('.')?;
        let (week, rest) = tzset_num(rest, 1, 5)?;
        let rest = rest.strip_prefix('.')?;
        let (day, rest) = tzset_num(rest, 0, 6)?;
        r.kind = RuleKind::MonthWeekDay;
        r.day = day;
        r.week = week;
        r.mon = mon;
        s = rest;
    } else {
        let (day, rest) = tzset_num(s, 0, 365)?;
        r.kind = RuleKind::Doy;
        r.day = day;
        s = rest;
    }
    if !s.starts_with('/') {
        r.time = 2 * SECONDS_PER_HOUR;
        return Some((r, s));
    }
    let (offset, rest) = tzset_offset(&s[1..])?;
    r.time = offset;
    Some((r, rest))
}

fn tzset_num(s: &str, min: i64, max: i64) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut num = 0i64;
    for (i, r) in s.char_indices() {
        if !r.is_ascii_digit() {
            if i == 0 || num < min {
                return None;
            }
            return Some((num, &s[i..]));
        }
        num = num * 10 + i64::from(r as u8 - b'0');
        if num > max {
            return None;
        }
    }
    if num < min {
        return None;
    }
    Some((num, ""))
}

fn tzrule_time(year: i64, r: &Rule, off: i64) -> i64 {
    let s = match r.kind {
        RuleKind::Julian => {
            let mut s = (r.day - 1) * SECONDS_PER_DAY;
            if is_leap(year) && r.day >= 60 {
                s += SECONDS_PER_DAY;
            }
            s
        }
        RuleKind::Doy => r.day * SECONDS_PER_DAY,
        RuleKind::MonthWeekDay => {
            let m1 = (r.mon + 9) % 12 + 1;
            let mut yy0 = year;
            if r.mon <= 2 {
                yy0 -= 1;
            }
            let yy1 = yy0 / 100;
            let yy2 = yy0 % 100;
            let mut dow = ((26 * m1 - 2) / 10 + 1 + yy2 + yy2 / 4 + yy1 / 4 - 2 * yy1) % 7;
            if dow < 0 {
                dow += 7;
            }
            let mut d = r.day - dow;
            if d < 0 {
                d += 7;
            }
            for _ in 1..r.week {
                if d + 7 >= days_in(r.mon, year) {
                    break;
                }
                d += 7;
            }
            d += days_before(r.mon);
            if is_leap(year) && r.mon > 2 {
                d += 1;
            }
            d * SECONDS_PER_DAY
        }
    };
    s + r.time - off
}

fn is_leap(year: i64) -> bool {
    let mask = if year % 25 != 0 { 3 } else { 0xf };
    year & mask == 0
}

fn days_before(m: i64) -> i64 {
    let adj = if m >= 3 { -2 } else { 0 };
    (214 * m - 211) / 7 + adj
}

fn days_in(m: i64, year: i64) -> i64 {
    if m == 2 {
        return if is_leap(year) { 29 } else { 28 };
    }
    30 + ((m + (m >> 3)) & 1)
}

// ---- absolute calendar ----

fn date_to_abs_days(year: i64, month: i64, day: i64) -> u64 {
    let mut amonth = month as u32;
    let jan_feb: u32 = if amonth < 3 { 1 } else { 0 };
    amonth = amonth.wrapping_add(12 * jan_feb);
    let y = (year as u64)
        .wrapping_sub(u64::from(jan_feb))
        .wrapping_add(ABSOLUTE_YEARS as u64);
    let ayday = (979u32.wrapping_mul(amonth).wrapping_sub(2919)) >> 5;
    let century = y / 100;
    let cyear = (y % 100) as u32;
    let cday = 1461 * cyear / 4;
    let centurydays = 146_097u64.wrapping_mul(century) / 4;
    centurydays.wrapping_add((i64::from(cday + ayday) + day - 1) as u64)
}

fn abs_seconds_days(abs: u64) -> u64 {
    abs / SECONDS_PER_DAY as u64
}

/// (century, cyear, ayday)
fn abs_days_split(days: u64) -> (u64, u32, u32) {
    let d = days.wrapping_mul(4).wrapping_add(3);
    let century = d / 146_097;
    let cd = ((d % 146_097) as u32) | 3;
    let prod = u64::from(2_939_745u32) * u64::from(cd);
    let hi = (prod >> 32) as u32;
    let lo = prod as u32;
    (century, hi, lo / 2_939_745 / 4)
}

fn ayday_split(ayday: u32) -> (u32, i64) {
    let d = 2141 * ayday + 197_913;
    (d >> 16, 1 + i64::from((d & 0xFFFF) / 2141))
}

fn ayday_jan_feb(ayday: u32) -> u32 {
    if i64::from(ayday) >= MARCH_THRU_DECEMBER {
        1
    } else {
        0
    }
}

fn century_leap(century: u64, cyear: u32) -> i64 {
    let y4 = i64::from(cyear.is_multiple_of(4));
    let y100 = i64::from(cyear != 0);
    let y400 = i64::from(century.is_multiple_of(4));
    y4 & (y100 | y400)
}

fn century_year(century: u64, cyear: u32, jan_feb: u32) -> i64 {
    (century
        .wrapping_mul(100)
        .wrapping_sub(ABSOLUTE_YEARS as u64) as i64)
        + i64::from(cyear)
        + i64::from(jan_feb)
}

fn ayday_yday(ayday: u32, jan_feb: u32, leap: i64) -> i64 {
    i64::from(ayday) + (1 + 31 + 28) + (leap & !i64::from(jan_feb)) - 365 * i64::from(jan_feb)
}

fn abs_days_date(days: u64) -> (i64, i64, i64) {
    let (century, cyear, ayday) = abs_days_split(days);
    let (amonth, day) = ayday_split(ayday);
    let jan_feb = ayday_jan_feb(ayday);
    let year = century_year(century, cyear, jan_feb);
    let month = i64::from(amonth) - i64::from(jan_feb) * 12;
    (year, month, day)
}

fn abs_days_year_yday(days: u64) -> (i64, i64) {
    let (century, cyear, ayday) = abs_days_split(days);
    let jan_feb = ayday_jan_feb(ayday);
    let year = century_year(century, cyear, jan_feb);
    let yday = ayday_yday(ayday, jan_feb, century_leap(century, cyear));
    (year, yday)
}

fn abs_days_weekday(days: u64) -> i64 {
    (days.wrapping_add(3) % 7) as i64
}

fn abs_clock(abs: u64) -> (i64, i64, i64) {
    let mut sec = (abs % SECONDS_PER_DAY as u64) as i64;
    let hour = sec / SECONDS_PER_HOUR;
    sec -= hour * SECONDS_PER_HOUR;
    let min = sec / SECONDS_PER_MINUTE;
    sec -= min * SECONDS_PER_MINUTE;
    (hour, min, sec)
}

// ---- evaluation context: Local and the clock ----

/// A clock reading: Unix seconds, nanoseconds, and an optional monotonic
/// reading (nanoseconds since process start, as Go's `startNano`).
#[derive(Clone, Copy, Debug)]
pub struct ClockReading {
    pub sec: i64,
    pub nsec: i32,
    pub mono: Option<i64>,
}

pub type Clock = fn() -> ClockReading;

struct Ctx {
    local: Arc<Location>,
    clock: Option<Clock>,
}

thread_local! {
    static CTX: RefCell<Option<Ctx>> = const { RefCell::new(None) };
}

/// Install `Local` and the clock for evaluations on this thread.
pub fn set_context(local: Arc<Location>, clock: Option<Clock>) {
    CTX.with(|c| *c.borrow_mut() = Some(Ctx { local, clock }));
}

pub fn utc_loc() -> Arc<Location> {
    static UTC: OnceLock<Arc<Location>> = OnceLock::new();
    UTC.get_or_init(|| {
        Arc::new(Location {
            name: "UTC".into(),
            ..Location::default()
        })
    })
    .clone()
}

/// The process `Local` location, initialized like Go's `initLocal`.
pub fn process_local() -> Arc<Location> {
    static LOCAL: OnceLock<Arc<Location>> = OnceLock::new();
    LOCAL.get_or_init(|| Arc::new(init_local())).clone()
}

pub fn local_loc() -> Arc<Location> {
    CTX.with(|c| c.borrow().as_ref().map(|c| c.local.clone()))
        .unwrap_or_else(process_local)
}

fn is_utc(l: &Arc<Location>) -> bool {
    Arc::ptr_eq(l, &utc_loc())
}

fn is_local(l: &Arc<Location>) -> bool {
    Arc::ptr_eq(l, &local_loc())
}

fn real_clock() -> ClockReading {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let start = *START.get_or_init(std::time::Instant::now);
    let now = std::time::SystemTime::now();
    let (sec, nsec) = match now.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i32),
        Err(e) => {
            let d = e.duration();
            let mut sec = -(d.as_secs() as i64);
            let mut nsec = -(d.subsec_nanos() as i32);
            if nsec < 0 {
                nsec += 1_000_000_000;
                sec -= 1;
            }
            (sec, nsec)
        }
    };
    let mono = start.elapsed().as_nanos() as i64 + 1;
    ClockReading {
        sec,
        nsec,
        mono: Some(mono),
    }
}

/// `time.Now()`
pub fn now() -> Time {
    let clock = CTX
        .with(|c| c.borrow().as_ref().and_then(|c| c.clock))
        .unwrap_or(real_clock);
    let r = clock();
    let local = Some(local_loc());
    match r.mono {
        None => Time {
            wall: r.nsec as u64,
            ext: r.sec + UNIX_TO_INTERNAL,
            loc: local,
        },
        Some(mono) => {
            let sec = r.sec + UNIX_TO_INTERNAL - MIN_WALL;
            if (sec as u64) >> 33 != 0 {
                return Time {
                    wall: r.nsec as u64,
                    ext: sec + MIN_WALL,
                    loc: local,
                };
            }
            Time {
                wall: HAS_MONOTONIC | (sec as u64) << NSEC_SHIFT | r.nsec as u64,
                ext: mono,
                loc: local,
            }
        }
    }
}

// ---- Time ----

/// `time.Time`; `loc == None` is UTC.
#[derive(Clone, Debug)]
pub struct Time {
    wall: u64,
    ext: i64,
    loc: Option<Arc<Location>>,
}

fn loc_get(loc: &Option<Arc<Location>>) -> Arc<Location> {
    match loc {
        None => utc_loc(),
        Some(l) => l.clone(),
    }
}

impl Time {
    pub fn zero() -> Time {
        Time {
            wall: 0,
            ext: 0,
            loc: None,
        }
    }

    fn nsec(&self) -> i64 {
        (self.wall & NSEC_MASK) as i64
    }

    fn sec(&self) -> i64 {
        if self.wall & HAS_MONOTONIC != 0 {
            return WALL_TO_INTERNAL + ((self.wall << 1) >> (NSEC_SHIFT + 1)) as i64;
        }
        self.ext
    }

    fn unix_sec(&self) -> i64 {
        self.sec().wrapping_add(INTERNAL_TO_UNIX)
    }

    fn add_sec(&mut self, d: i64) {
        if self.wall & HAS_MONOTONIC != 0 {
            let sec = ((self.wall << 1) >> (NSEC_SHIFT + 1)) as i64;
            let dsec = sec.wrapping_add(d);
            if (0..=(1i64 << 33) - 1).contains(&dsec) {
                self.wall = self.wall & NSEC_MASK | (dsec as u64) << NSEC_SHIFT | HAS_MONOTONIC;
                return;
            }
            self.strip_mono();
        }
        let sum = self.ext.wrapping_add(d);
        if (sum > self.ext) == (d > 0) {
            self.ext = sum;
        } else if d > 0 {
            self.ext = i64::MAX;
        } else {
            self.ext = -i64::MAX;
        }
    }

    fn set_loc(&mut self, loc: Arc<Location>) {
        self.strip_mono();
        self.loc = if is_utc(&loc) { None } else { Some(loc) };
    }

    fn strip_mono(&mut self) {
        if self.wall & HAS_MONOTONIC != 0 {
            self.ext = self.sec();
            self.wall &= NSEC_MASK;
        }
    }

    pub fn is_zero(&self) -> bool {
        self.wall == 0 && self.ext == 0
    }

    pub fn after(&self, u: &Time) -> bool {
        if self.wall & u.wall & HAS_MONOTONIC != 0 {
            return self.ext > u.ext;
        }
        let (ts, us) = (self.sec(), u.sec());
        ts > us || (ts == us && self.nsec() > u.nsec())
    }

    pub fn before(&self, u: &Time) -> bool {
        if self.wall & u.wall & HAS_MONOTONIC != 0 {
            return self.ext < u.ext;
        }
        let (ts, us) = (self.sec(), u.sec());
        ts < us || (ts == us && self.nsec() < u.nsec())
    }

    pub fn compare(&self, u: &Time) -> i64 {
        let (tc, uc) = if self.wall & u.wall & HAS_MONOTONIC != 0 {
            (self.ext, u.ext)
        } else {
            let (tc, uc) = (self.sec(), u.sec());
            if tc == uc {
                (self.nsec(), u.nsec())
            } else {
                (tc, uc)
            }
        };
        match tc.cmp(&uc) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Greater => 1,
            std::cmp::Ordering::Equal => 0,
        }
    }

    pub fn equal(&self, u: &Time) -> bool {
        if self.wall & u.wall & HAS_MONOTONIC != 0 {
            return self.ext == u.ext;
        }
        self.sec() == u.sec() && self.nsec() == u.nsec()
    }

    /// Go `==` on Time values (same wall, ext and Location pointer).
    pub fn struct_eq(&self, u: &Time) -> bool {
        self.wall == u.wall
            && self.ext == u.ext
            && match (&self.loc, &u.loc) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }

    /// `reflect.DeepEqual` on Time values.
    pub fn deep_eq(&self, u: &Time) -> bool {
        self.wall == u.wall
            && self.ext == u.ext
            && match (&self.loc, &u.loc) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a.deep_eq(b),
                _ => false,
            }
    }

    fn abs_sec(&self) -> u64 {
        self.locabs().2
    }

    /// (zone name, offset, absolute seconds)
    fn locabs(&self) -> (String, i64, u64) {
        let l = loc_get(&self.loc);
        let mut sec = self.unix_sec();
        let (name, offset);
        if !is_utc(&l) {
            if let Some(z) = &l.cache_zone
                && l.cache_start <= sec
                && sec < l.cache_end
            {
                name = z.name.clone();
                offset = z.offset;
            } else {
                let r = l.lookup(sec);
                name = r.0;
                offset = r.1;
            }
            sec = sec.wrapping_add(offset);
        } else {
            name = "UTC".into();
            offset = 0;
        }
        (
            name,
            offset,
            sec.wrapping_add(UNIX_TO_INTERNAL + INTERNAL_TO_ABSOLUTE) as u64,
        )
    }

    pub fn date(&self) -> (i64, i64, i64) {
        abs_days_date(abs_seconds_days(self.abs_sec()))
    }
    pub fn year(&self) -> i64 {
        self.date().0
    }
    pub fn month(&self) -> i64 {
        self.date().1
    }
    pub fn day(&self) -> i64 {
        self.date().2
    }
    pub fn weekday(&self) -> i64 {
        abs_days_weekday(abs_seconds_days(self.abs_sec()))
    }
    pub fn iso_week(&self) -> (i64, i64) {
        let days = abs_seconds_days(self.abs_sec());
        let wd = abs_days_weekday(days.wrapping_sub(1));
        let thu = days.wrapping_add((4 - (wd + 1)) as u64);
        let (year, yday) = abs_days_year_yday(thu);
        (year, (yday - 1) / 7 + 1)
    }
    pub fn clock(&self) -> (i64, i64, i64) {
        abs_clock(self.abs_sec())
    }
    pub fn hour(&self) -> i64 {
        (self.abs_sec() % SECONDS_PER_DAY as u64) as i64 / SECONDS_PER_HOUR
    }
    pub fn minute(&self) -> i64 {
        (self.abs_sec() % SECONDS_PER_HOUR as u64) as i64 / SECONDS_PER_MINUTE
    }
    pub fn second(&self) -> i64 {
        (self.abs_sec() % SECONDS_PER_MINUTE as u64) as i64
    }
    pub fn nanosecond(&self) -> i64 {
        self.nsec()
    }
    pub fn year_day(&self) -> i64 {
        abs_days_year_yday(abs_seconds_days(self.abs_sec())).1
    }

    pub fn add(&self, d: i64) -> Time {
        let mut t = self.clone();
        let mut dsec = d / 1_000_000_000;
        let mut nsec = self.nsec() + d % 1_000_000_000;
        if nsec >= 1_000_000_000 {
            dsec += 1;
            nsec -= 1_000_000_000;
        } else if nsec < 0 {
            dsec -= 1;
            nsec += 1_000_000_000;
        }
        t.wall = t.wall & !NSEC_MASK | nsec as u64;
        t.add_sec(dsec);
        if t.wall & HAS_MONOTONIC != 0 {
            let te = t.ext.wrapping_add(d);
            if (d < 0 && te > t.ext) || (d > 0 && te < t.ext) {
                t.strip_mono();
            } else {
                t.ext = te;
            }
        }
        t
    }

    pub fn sub(&self, u: &Time) -> i64 {
        if self.wall & u.wall & HAS_MONOTONIC != 0 {
            return sub_mono(self.ext, u.ext);
        }
        let d = (self.sec().wrapping_sub(u.sec()))
            .wrapping_mul(SECOND)
            .wrapping_add(self.nsec() - u.nsec());
        if u.add(d).equal(self) {
            d
        } else if self.before(u) {
            MIN_DURATION
        } else {
            MAX_DURATION
        }
    }

    pub fn add_date(&self, years: i64, months: i64, days: i64) -> Time {
        let (year, month, day) = self.date();
        let (hour, min, sec) = self.clock();
        date(
            year.wrapping_add(years),
            month.wrapping_add(months),
            day.wrapping_add(days),
            hour,
            min,
            sec,
            self.nsec(),
            &self.location(),
        )
    }

    pub fn utc(&self) -> Time {
        let mut t = self.clone();
        t.set_loc(utc_loc());
        t
    }

    pub fn local(&self) -> Time {
        let mut t = self.clone();
        t.set_loc(local_loc());
        t
    }

    pub fn in_(&self, loc: Arc<Location>) -> Time {
        let mut t = self.clone();
        t.set_loc(loc);
        t
    }

    /// The `wall` and `ext` fields, in the order `internal/fmtsort` compares them.
    pub fn fmtsort_key(&self) -> (u64, i64) {
        (self.wall, self.ext)
    }

    pub fn location(&self) -> Arc<Location> {
        loc_get(&self.loc)
    }

    pub fn zone(&self) -> (String, i64) {
        let r = loc_get(&self.loc).lookup(self.unix_sec());
        (r.0, r.1)
    }

    pub fn zone_bounds(&self) -> (Time, Time) {
        let l = loc_get(&self.loc);
        let (_, _, start_sec, end_sec, _) = l.lookup(self.unix_sec());
        let mut start = Time::zero();
        let mut end = Time::zero();
        if start_sec != ALPHA {
            start = unix_time(start_sec, 0);
            start.set_loc(l.clone());
        }
        if end_sec != OMEGA {
            end = unix_time(end_sec, 0);
            end.set_loc(l);
        }
        (start, end)
    }

    pub fn unix(&self) -> i64 {
        self.unix_sec()
    }
    pub fn unix_milli(&self) -> i64 {
        self.unix_sec()
            .wrapping_mul(1000)
            .wrapping_add(self.nsec() / 1_000_000)
    }
    pub fn unix_micro(&self) -> i64 {
        self.unix_sec()
            .wrapping_mul(1_000_000)
            .wrapping_add(self.nsec() / 1000)
    }
    pub fn unix_nano(&self) -> i64 {
        self.unix_sec()
            .wrapping_mul(1_000_000_000)
            .wrapping_add(self.nsec())
    }

    pub fn is_dst(&self) -> bool {
        loc_get(&self.loc).lookup(self.unix()).4
    }

    pub fn append_binary(&self, mut b: Vec<u8>) -> Result<Vec<u8>, String> {
        let offset_min: i16;
        let mut offset_sec: i8 = 0;
        let mut version = 1u8;
        if is_utc(&self.location()) {
            offset_min = -1;
        } else {
            let (_, mut offset) = self.zone();
            if offset % 60 != 0 {
                version = 2;
                offset_sec = (offset % 60) as i8;
            }
            offset /= 60;
            if !(-32768..=32767).contains(&offset) || offset == -1 {
                return Err("Time.MarshalBinary: unexpected zone offset".into());
            }
            offset_min = offset as i16;
        }
        let sec = self.sec();
        let nsec = self.nsec() as i32;
        b.push(version);
        b.extend_from_slice(&sec.to_be_bytes());
        b.extend_from_slice(&nsec.to_be_bytes());
        b.extend_from_slice(&offset_min.to_be_bytes());
        if version == 2 {
            b.push(offset_sec as u8);
        }
        Ok(b)
    }

    pub fn marshal_json(&self) -> Result<Vec<u8>, String> {
        let mut b = vec![b'"'];
        let r = self.append_strict_rfc3339(&mut b);
        b.push(b'"');
        match r {
            Ok(()) => Ok(b),
            Err(e) => Err(format!("Time.MarshalJSON: {e}")),
        }
    }

    pub fn append_text(&self, mut b: Vec<u8>, prefix: &str) -> Result<Vec<u8>, String> {
        match self.append_strict_rfc3339(&mut b) {
            Ok(()) => Ok(b),
            Err(e) => Err(format!("{prefix}{e}")),
        }
    }

    fn append_strict_rfc3339(&self, b: &mut Vec<u8>) -> Result<(), &'static str> {
        let n0 = b.len();
        self.append_format_rfc3339(b, true);
        let num2 = |x: &[u8]| 10 * (x[0].wrapping_sub(b'0')) + x[1].wrapping_sub(b'0');
        if b.get(n0 + 4) != Some(&b'-') {
            return Err("year outside of range [0,9999]");
        }
        if b.last() != Some(&b'Z') {
            let c = b[b.len() - 6];
            if c.is_ascii_digit() || num2(&b[b.len() - 5..]) >= 24 {
                return Err("timezone hour outside of range [0,23]");
            }
        }
        Ok(())
    }

    pub fn truncate(&self, d: i64) -> Time {
        let mut t = self.clone();
        t.strip_mono();
        if d <= 0 {
            return t;
        }
        let (_, r) = div(&t, d);
        t.add(r.wrapping_neg())
    }

    pub fn round(&self, d: i64) -> Time {
        let mut t = self.clone();
        t.strip_mono();
        if d <= 0 {
            return t;
        }
        let (_, r) = div(&t, d);
        if less_than_half(r, d) {
            return t.add(r.wrapping_neg());
        }
        t.add(d.wrapping_sub(r))
    }

    pub fn string(&self) -> String {
        let mut s = self.format(b"2006-01-02 15:04:05.999999999 -0700 MST");
        if self.wall & HAS_MONOTONIC != 0 {
            let mut m2 = self.ext as u64;
            let mut sign = b'+';
            if self.ext < 0 {
                sign = b'-';
                m2 = m2.wrapping_neg();
            }
            let (m1, m2) = (m2 / 1_000_000_000, m2 % 1_000_000_000);
            let (m0, m1) = (m1 / 1_000_000_000, m1 % 1_000_000_000);
            let mut buf = b" m=".to_vec();
            buf.push(sign);
            let mut wid = 0;
            if m0 != 0 {
                append_int(&mut buf, m0 as i64, 0);
                wid = 9;
            }
            append_int(&mut buf, m1 as i64, wid);
            buf.push(b'.');
            append_int(&mut buf, m2 as i64, 9);
            s.extend_from_slice(&buf);
        }
        crate::gobytes::esc(&s)
    }

    pub fn go_string(&self) -> String {
        let abs = self.abs_sec();
        let (year, month, day) = abs_days_date(abs_seconds_days(abs));
        let (hour, minute, second) = abs_clock(abs);
        let mut buf = b"time.Date(".to_vec();
        append_int(&mut buf, year, 0);
        if (1..=12).contains(&month) {
            buf.extend_from_slice(b", time.");
            buf.extend_from_slice(LONG_MONTH_NAMES[(month - 1) as usize].as_bytes());
        } else {
            append_int(&mut buf, month, 0);
        }
        for v in [day, hour, minute, second, self.nanosecond()] {
            buf.extend_from_slice(b", ");
            append_int(&mut buf, v, 0);
        }
        buf.extend_from_slice(b", ");
        let loc = self.location();
        if is_utc(&loc) {
            buf.extend_from_slice(b"time.UTC");
        } else if is_local(&loc) {
            buf.extend_from_slice(b"time.Local");
        } else {
            buf.extend_from_slice(b"time.Location(");
            buf.extend_from_slice(time_quote(&crate::gobytes::unesc(&loc.name)).as_bytes());
            buf.push(b')');
        }
        buf.push(b')');
        crate::gobytes::esc(&buf)
    }

    pub fn format(&self, layout: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        self.append_format(&mut b, layout);
        b
    }

    pub fn append_format(&self, b: &mut Vec<u8>, layout: &[u8]) {
        if layout == RFC3339.as_bytes() {
            self.append_format_rfc3339(b, false);
        } else if layout == RFC3339_NANO.as_bytes() {
            self.append_format_rfc3339(b, true);
        } else {
            self.append_format_layout(b, layout);
        }
    }

    fn append_format_rfc3339(&self, b: &mut Vec<u8>, nanos: bool) {
        let (_, offset, abs) = self.locabs();
        let (year, month, day) = abs_days_date(abs_seconds_days(abs));
        append_int(b, year, 4);
        b.push(b'-');
        append_int(b, month, 2);
        b.push(b'-');
        append_int(b, day, 2);
        b.push(b'T');
        let (hour, min, sec) = abs_clock(abs);
        append_int(b, hour, 2);
        b.push(b':');
        append_int(b, min, 2);
        b.push(b':');
        append_int(b, sec, 2);
        if nanos {
            let std = std_frac_second(STD_FRAC_SECOND9, 9, b'.');
            append_nano(b, self.nanosecond(), std);
        }
        if offset == 0 {
            b.push(b'Z');
            return;
        }
        let mut zone = offset / 60;
        if zone < 0 {
            b.push(b'-');
            zone = -zone;
        } else {
            b.push(b'+');
        }
        append_int(b, zone / 60, 2);
        b.push(b':');
        append_int(b, zone % 60, 2);
    }

    fn append_format_layout(&self, b: &mut Vec<u8>, layout: &[u8]) {
        let (name, offset, abs) = self.locabs();
        let days = abs_seconds_days(abs);
        let (mut year, mut month, mut day) = (-1i64, 0i64, 0i64);
        let mut yday = -1i64;
        let (mut hour, mut min, mut sec) = (-1i64, 0i64, 0i64);
        let mut layout = layout;
        while !layout.is_empty() {
            let (prefix, std, suffix) = next_std_chunk(layout);
            b.extend_from_slice(prefix);
            if std == 0 {
                break;
            }
            layout = suffix;
            if year < 0 && std & STD_NEED_DATE != 0 {
                (year, month, day) = abs_days_date(days);
            }
            if yday < 0 && std & STD_NEED_YDAY != 0 {
                yday = abs_days_year_yday(days).1;
            }
            if hour < 0 && std & STD_NEED_CLOCK != 0 {
                (hour, min, sec) = abs_clock(abs);
            }
            match std & STD_MASK {
                STD_YEAR => {
                    let y = if year < 0 { -year } else { year };
                    append_int(b, y % 100, 2);
                }
                STD_LONG_YEAR => append_int(b, year, 4),
                STD_MONTH => b.extend_from_slice(&month_string(month).as_bytes()[..3]),
                STD_LONG_MONTH => b.extend_from_slice(month_string(month).as_bytes()),
                STD_NUM_MONTH => append_int(b, month, 0),
                STD_ZERO_MONTH => append_int(b, month, 2),
                STD_WEEK_DAY => {
                    b.extend_from_slice(&weekday_string(abs_days_weekday(days)).as_bytes()[..3])
                }
                STD_LONG_WEEK_DAY => {
                    b.extend_from_slice(weekday_string(abs_days_weekday(days)).as_bytes())
                }
                STD_DAY => append_int(b, day, 0),
                STD_UNDER_DAY => {
                    if day < 10 {
                        b.push(b' ');
                    }
                    append_int(b, day, 0);
                }
                STD_ZERO_DAY => append_int(b, day, 2),
                STD_UNDER_YEAR_DAY => {
                    if yday < 100 {
                        b.push(b' ');
                        if yday < 10 {
                            b.push(b' ');
                        }
                    }
                    append_int(b, yday, 0);
                }
                STD_ZERO_YEAR_DAY => append_int(b, yday, 3),
                STD_HOUR => append_int(b, hour, 2),
                STD_HOUR12 | STD_ZERO_HOUR12 => {
                    let mut hr = hour % 12;
                    if hr == 0 {
                        hr = 12;
                    }
                    append_int(b, hr, if std & STD_MASK == STD_HOUR12 { 0 } else { 2 });
                }
                STD_MINUTE => append_int(b, min, 0),
                STD_ZERO_MINUTE => append_int(b, min, 2),
                STD_SECOND => append_int(b, sec, 0),
                STD_ZERO_SECOND => append_int(b, sec, 2),
                STD_PM => b.extend_from_slice(if hour >= 12 { b"PM" } else { b"AM" }),
                STD_PM_LOWER => b.extend_from_slice(if hour >= 12 { b"pm" } else { b"am" }),
                STD_ISO8601_TZ
                | STD_ISO8601_COLON_TZ
                | STD_ISO8601_SECONDS_TZ
                | STD_ISO8601_SHORT_TZ
                | STD_ISO8601_COLON_SECONDS_TZ
                | STD_NUM_TZ
                | STD_NUM_COLON_TZ
                | STD_NUM_SECONDS_TZ
                | STD_NUM_SHORT_TZ
                | STD_NUM_COLON_SECONDS_TZ => {
                    let iso = matches!(
                        std,
                        STD_ISO8601_TZ
                            | STD_ISO8601_COLON_TZ
                            | STD_ISO8601_SECONDS_TZ
                            | STD_ISO8601_SHORT_TZ
                            | STD_ISO8601_COLON_SECONDS_TZ
                    );
                    if offset == 0 && iso {
                        b.push(b'Z');
                        continue;
                    }
                    let mut zone = offset / 60;
                    let mut absoffset = offset;
                    if zone < 0 {
                        b.push(b'-');
                        zone = -zone;
                        absoffset = -absoffset;
                    } else {
                        b.push(b'+');
                    }
                    append_int(b, zone / 60, 2);
                    if matches!(
                        std,
                        STD_ISO8601_COLON_TZ
                            | STD_NUM_COLON_TZ
                            | STD_ISO8601_COLON_SECONDS_TZ
                            | STD_NUM_COLON_SECONDS_TZ
                    ) {
                        b.push(b':');
                    }
                    if std != STD_NUM_SHORT_TZ && std != STD_ISO8601_SHORT_TZ {
                        append_int(b, zone % 60, 2);
                    }
                    if matches!(
                        std,
                        STD_ISO8601_SECONDS_TZ
                            | STD_NUM_SECONDS_TZ
                            | STD_NUM_COLON_SECONDS_TZ
                            | STD_ISO8601_COLON_SECONDS_TZ
                    ) {
                        if std == STD_NUM_COLON_SECONDS_TZ || std == STD_ISO8601_COLON_SECONDS_TZ {
                            b.push(b':');
                        }
                        append_int(b, absoffset % 60, 2);
                    }
                }
                STD_TZ => {
                    if !name.is_empty() {
                        b.extend_from_slice(&crate::gobytes::unesc(&name));
                        continue;
                    }
                    let mut zone = offset / 60;
                    if zone < 0 {
                        b.push(b'-');
                        zone = -zone;
                    } else {
                        b.push(b'+');
                    }
                    append_int(b, zone / 60, 2);
                    append_int(b, zone % 60, 2);
                }
                STD_FRAC_SECOND0 | STD_FRAC_SECOND9 => append_nano(b, self.nanosecond(), std),
                _ => {}
            }
        }
    }
}

fn sub_mono(t: i64, u: i64) -> i64 {
    let d = t.wrapping_sub(u);
    if d < 0 && t > u {
        return MAX_DURATION;
    }
    if d > 0 && t < u {
        return MIN_DURATION;
    }
    d
}

fn less_than_half(x: i64, y: i64) -> bool {
    (x as u64).wrapping_add(x as u64) < y as u64
}

fn div(t: &Time, d: i64) -> (i64, i64) {
    let mut neg = false;
    let mut nsec = t.nsec();
    let mut sec = t.sec();
    if sec < 0 {
        neg = true;
        sec = sec.wrapping_neg();
        nsec = -nsec;
        if nsec < 0 {
            nsec += 1_000_000_000;
            sec -= 1;
        }
    }
    let mut qmod2;
    let mut r;
    if d < SECOND && SECOND % (d + d) == 0 {
        qmod2 = (nsec / d) & 1;
        r = nsec % d;
    } else if d % SECOND == 0 {
        let d1 = d / SECOND;
        qmod2 = (sec / d1) & 1;
        r = (sec % d1) * SECOND + nsec;
    } else {
        let sec = sec as u64;
        let mut tmp = (sec >> 32) * 1_000_000_000;
        let mut u1 = tmp >> 32;
        let mut u0 = tmp << 32;
        tmp = (sec & 0xFFFF_FFFF) * 1_000_000_000;
        let (mut u0x, mut nu0) = (u0, u0.wrapping_add(tmp));
        u0 = nu0;
        if u0 < u0x {
            u1 += 1;
        }
        (u0x, nu0) = (u0, u0.wrapping_add(nsec as u64));
        u0 = nu0;
        if u0 < u0x {
            u1 += 1;
        }
        let mut d1 = d as u64;
        while d1 >> 63 != 1 {
            d1 <<= 1;
        }
        let mut d0 = 0u64;
        loop {
            qmod2 = 0;
            if u1 > d1 || (u1 == d1 && u0 >= d0) {
                qmod2 = 1;
                u0x = u0;
                u0 = u0.wrapping_sub(d0);
                if u0 > u0x {
                    u1 = u1.wrapping_sub(1);
                }
                u1 = u1.wrapping_sub(d1);
            }
            if d1 == 0 && d0 == d as u64 {
                break;
            }
            d0 >>= 1;
            d0 |= (d1 & 1) << 63;
            d1 >>= 1;
        }
        r = u0 as i64;
    }
    if neg && r != 0 {
        qmod2 ^= 1;
        r = d - r;
    }
    (qmod2, r)
}

fn unix_time(sec: i64, nsec: i64) -> Time {
    Time {
        wall: nsec as u64,
        ext: sec.wrapping_add(UNIX_TO_INTERNAL),
        loc: Some(local_loc()),
    }
}

fn norm(hi: i64, lo: i64, base: i64) -> (i64, i64) {
    let (mut hi, mut lo) = (hi, lo);
    if lo < 0 {
        let n = (-lo - 1) / base + 1;
        hi = hi.wrapping_sub(n);
        lo += n * base;
    }
    if lo >= base {
        let n = lo / base;
        hi = hi.wrapping_add(n);
        lo -= n * base;
    }
    (hi, lo)
}

/// `time.Date`
#[allow(clippy::too_many_arguments)]
pub fn date(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
    nsec: i64,
    loc: &Arc<Location>,
) -> Time {
    let m = month.wrapping_sub(1);
    let (year, m) = norm(year, m, 12);
    let month = m + 1;
    let (sec, nsec) = norm(sec, nsec, 1_000_000_000);
    let (min, sec) = norm(min, sec, 60);
    let (hour, min) = norm(hour, min, 60);
    let (day, hour) = norm(day, hour, 24);
    let mut unix = (date_to_abs_days(year, month, day) as i64)
        .wrapping_mul(SECONDS_PER_DAY)
        .wrapping_add(
            hour.wrapping_mul(SECONDS_PER_HOUR)
                .wrapping_add(min.wrapping_mul(SECONDS_PER_MINUTE))
                .wrapping_add(sec),
        )
        .wrapping_add(ABSOLUTE_TO_UNIX);
    let (_, mut offset, start, end, _) = loc.lookup(unix);
    if offset != 0 {
        let utc = unix.wrapping_sub(offset);
        if utc < start || utc >= end {
            offset = loc.lookup(utc).1;
        }
        unix = unix.wrapping_sub(offset);
    }
    let mut t = unix_time(unix, nsec);
    t.set_loc(loc.clone());
    t
}

/// `time.FixedZone`
pub fn fixed_zone(name: &str, offset: i64) -> Arc<Location> {
    static UNNAMED: OnceLock<Vec<Arc<Location>>> = OnceLock::new();
    let hour = offset / 60 / 60;
    if name.is_empty() && (-12..=14).contains(&hour) && hour * 60 * 60 == offset {
        let zones =
            UNNAMED.get_or_init(|| (-12..=14).map(|h| make_fixed_zone("", h * 3600)).collect());
        if let Some(z) = zones.get((hour + 12) as usize) {
            return z.clone();
        }
    }
    make_fixed_zone(name, offset)
}

fn make_fixed_zone(name: &str, offset: i64) -> Arc<Location> {
    let z = Zone {
        name: name.to_string(),
        offset,
        is_dst: false,
    };
    Arc::new(Location {
        name: name.to_string(),
        zone: vec![z.clone()],
        tx: vec![ZoneTrans {
            when: ALPHA,
            index: 0,
            isstd: false,
            isutc: false,
        }],
        extend: String::new(),
        cache_start: ALPHA,
        cache_end: OMEGA,
        cache_zone: Some(z),
    })
}

// ---- Duration ----

pub fn duration_string(d: i64) -> String {
    let mut buf = [0u8; 32];
    let mut w = buf.len();
    let mut u = d as u64;
    let neg = d < 0;
    if neg {
        u = u.wrapping_neg();
    }
    if u < SECOND as u64 {
        let prec;
        w -= 1;
        buf[w] = b's';
        w -= 1;
        if u == 0 {
            buf[w] = b'0';
            return String::from_utf8_lossy(&buf[w..]).into_owned();
        } else if u < 1000 {
            prec = 0;
            buf[w] = b'n';
        } else if u < 1_000_000 {
            prec = 3;
            w -= 1;
            buf[w..w + 2].copy_from_slice("µ".as_bytes());
        } else {
            prec = 6;
            buf[w] = b'm';
        }
        let (nw, nu) = fmt_frac(&mut buf, w, u, prec);
        w = fmt_int(&mut buf, nw, nu);
    } else {
        w -= 1;
        buf[w] = b's';
        let (nw, mut nu) = fmt_frac(&mut buf, w, u, 9);
        w = fmt_int(&mut buf, nw, nu % 60);
        nu /= 60;
        if nu > 0 {
            w -= 1;
            buf[w] = b'm';
            w = fmt_int(&mut buf, w, nu % 60);
            nu /= 60;
            if nu > 0 {
                w -= 1;
                buf[w] = b'h';
                w = fmt_int(&mut buf, w, nu);
            }
        }
    }
    if neg {
        w -= 1;
        buf[w] = b'-';
    }
    String::from_utf8_lossy(&buf[w..]).into_owned()
}

fn fmt_frac(buf: &mut [u8], w: usize, v: u64, prec: usize) -> (usize, u64) {
    let mut w = w;
    let mut v = v;
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            w -= 1;
            buf[w] = digit as u8 + b'0';
        }
        v /= 10;
    }
    if print {
        w -= 1;
        buf[w] = b'.';
    }
    (w, v)
}

fn fmt_int(buf: &mut [u8], w: usize, v: u64) -> usize {
    let mut w = w;
    let mut v = v;
    if v == 0 {
        w -= 1;
        buf[w] = b'0';
    } else {
        while v > 0 {
            w -= 1;
            buf[w] = (v % 10) as u8 + b'0';
            v /= 10;
        }
    }
    w
}

pub fn duration_seconds(d: i64) -> f64 {
    let sec = d / SECOND;
    let nsec = d % SECOND;
    sec as f64 + nsec as f64 / 1e9
}
pub fn duration_minutes(d: i64) -> f64 {
    let m = 60 * SECOND;
    (d / m) as f64 + (d % m) as f64 / (60.0 * 1e9)
}
pub fn duration_hours(d: i64) -> f64 {
    let h = 3600 * SECOND;
    (d / h) as f64 + (d % h) as f64 / (60.0 * 60.0 * 1e9)
}
pub fn duration_truncate(d: i64, m: i64) -> i64 {
    if m <= 0 {
        return d;
    }
    d - d % m
}
pub fn duration_round(d: i64, m: i64) -> i64 {
    if m <= 0 {
        return d;
    }
    let mut r = d % m;
    if d < 0 {
        r = -r;
        if less_than_half(r, m) {
            return d + r;
        }
        let d1 = d.wrapping_sub(m).wrapping_add(r);
        if d1 < d {
            return d1;
        }
        return MIN_DURATION;
    }
    if less_than_half(r, m) {
        return d - r;
    }
    let d1 = d.wrapping_add(m).wrapping_sub(r);
    if d1 > d {
        return d1;
    }
    MAX_DURATION
}
pub fn duration_abs(d: i64) -> i64 {
    if d >= 0 {
        d
    } else if d == MIN_DURATION {
        MAX_DURATION
    } else {
        -d
    }
}

pub const LONG_MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const SHORT_MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const LONG_DAY_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const SHORT_DAY_NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

pub fn month_string(m: i64) -> String {
    if (1..=12).contains(&m) {
        return LONG_MONTH_NAMES[(m - 1) as usize].to_string();
    }
    format!("%!Month({})", m as u64)
}

pub fn weekday_string(d: i64) -> String {
    if (0..=6).contains(&d) {
        return LONG_DAY_NAMES[d as usize].to_string();
    }
    format!("%!Weekday({})", d as u64)
}

// ---- format helpers ----

pub const RFC3339: &str = "2006-01-02T15:04:05Z07:00";
pub const RFC3339_NANO: &str = "2006-01-02T15:04:05.999999999Z07:00";

const STD_NEED_DATE: i64 = 1 << 8;
const STD_NEED_YDAY: i64 = 1 << 9;
const STD_NEED_CLOCK: i64 = 1 << 10;
const STD_ARG_SHIFT: i64 = 16;
const STD_SEPARATOR_SHIFT: i64 = 28;
const STD_MASK: i64 = (1 << STD_ARG_SHIFT) - 1;

const STD_LONG_MONTH: i64 = 1 + STD_NEED_DATE;
const STD_MONTH: i64 = 2 + STD_NEED_DATE;
const STD_NUM_MONTH: i64 = 3 + STD_NEED_DATE;
const STD_ZERO_MONTH: i64 = 4 + STD_NEED_DATE;
const STD_LONG_WEEK_DAY: i64 = 5 + STD_NEED_DATE;
const STD_WEEK_DAY: i64 = 6 + STD_NEED_DATE;
const STD_DAY: i64 = 7 + STD_NEED_DATE;
const STD_UNDER_DAY: i64 = 8 + STD_NEED_DATE;
const STD_ZERO_DAY: i64 = 9 + STD_NEED_DATE;
const STD_UNDER_YEAR_DAY: i64 = 10 + STD_NEED_YDAY;
const STD_ZERO_YEAR_DAY: i64 = 11 + STD_NEED_YDAY;
const STD_HOUR: i64 = 12 + STD_NEED_CLOCK;
const STD_HOUR12: i64 = 13 + STD_NEED_CLOCK;
const STD_ZERO_HOUR12: i64 = 14 + STD_NEED_CLOCK;
const STD_MINUTE: i64 = 15 + STD_NEED_CLOCK;
const STD_ZERO_MINUTE: i64 = 16 + STD_NEED_CLOCK;
const STD_SECOND: i64 = 17 + STD_NEED_CLOCK;
const STD_ZERO_SECOND: i64 = 18 + STD_NEED_CLOCK;
const STD_LONG_YEAR: i64 = 19 + STD_NEED_DATE;
const STD_YEAR: i64 = 20 + STD_NEED_DATE;
const STD_PM: i64 = 21 + STD_NEED_CLOCK;
const STD_PM_LOWER: i64 = 22 + STD_NEED_CLOCK;
const STD_TZ: i64 = 23;
const STD_ISO8601_TZ: i64 = 24;
const STD_ISO8601_SECONDS_TZ: i64 = 25;
const STD_ISO8601_SHORT_TZ: i64 = 26;
const STD_ISO8601_COLON_TZ: i64 = 27;
const STD_ISO8601_COLON_SECONDS_TZ: i64 = 28;
const STD_NUM_TZ: i64 = 29;
const STD_NUM_SECONDS_TZ: i64 = 30;
const STD_NUM_SHORT_TZ: i64 = 31;
const STD_NUM_COLON_TZ: i64 = 32;
const STD_NUM_COLON_SECONDS_TZ: i64 = 33;
const STD_FRAC_SECOND0: i64 = 34;
const STD_FRAC_SECOND9: i64 = 35;

const STD0X: [i64; 6] = [
    STD_ZERO_MONTH,
    STD_ZERO_DAY,
    STD_ZERO_HOUR12,
    STD_ZERO_MINUTE,
    STD_ZERO_SECOND,
    STD_YEAR,
];

fn starts_with_lower_case(s: &[u8]) -> bool {
    s.first().is_some_and(u8::is_ascii_lowercase)
}

fn is_digit_at(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

fn next_std_chunk(layout: &[u8]) -> (&[u8], i64, &[u8]) {
    let l = layout;
    let n = l.len();
    let has = |i: usize, s: &[u8]| n >= i + s.len() && &l[i..i + s.len()] == s;
    for i in 0..n {
        match l[i] {
            b'J' => {
                if has(i, b"Jan") {
                    if has(i, b"January") {
                        return (&l[..i], STD_LONG_MONTH, &l[i + 7..]);
                    }
                    if !starts_with_lower_case(&l[i + 3..]) {
                        return (&l[..i], STD_MONTH, &l[i + 3..]);
                    }
                }
            }
            b'M' => {
                if n >= i + 3 {
                    if has(i, b"Mon") {
                        if has(i, b"Monday") {
                            return (&l[..i], STD_LONG_WEEK_DAY, &l[i + 6..]);
                        }
                        if !starts_with_lower_case(&l[i + 3..]) {
                            return (&l[..i], STD_WEEK_DAY, &l[i + 3..]);
                        }
                    }
                    if has(i, b"MST") {
                        return (&l[..i], STD_TZ, &l[i + 3..]);
                    }
                }
            }
            b'0' => {
                if n >= i + 2 && (b'1'..=b'6').contains(&l[i + 1]) {
                    return (&l[..i], STD0X[usize::from(l[i + 1] - b'1')], &l[i + 2..]);
                }
                if n >= i + 3 && l[i + 1] == b'0' && l[i + 2] == b'2' {
                    return (&l[..i], STD_ZERO_YEAR_DAY, &l[i + 3..]);
                }
            }
            b'1' => {
                if n >= i + 2 && l[i + 1] == b'5' {
                    return (&l[..i], STD_HOUR, &l[i + 2..]);
                }
                return (&l[..i], STD_NUM_MONTH, &l[i + 1..]);
            }
            b'2' => {
                if has(i, b"2006") {
                    return (&l[..i], STD_LONG_YEAR, &l[i + 4..]);
                }
                return (&l[..i], STD_DAY, &l[i + 1..]);
            }
            b'_' => {
                if n >= i + 2 && l[i + 1] == b'2' {
                    if n >= i + 5 && &l[i + 1..i + 5] == b"2006" {
                        return (&l[..=i], STD_LONG_YEAR, &l[i + 5..]);
                    }
                    return (&l[..i], STD_UNDER_DAY, &l[i + 2..]);
                }
                if n >= i + 3 && l[i + 1] == b'_' && l[i + 2] == b'2' {
                    return (&l[..i], STD_UNDER_YEAR_DAY, &l[i + 3..]);
                }
            }
            b'3' => return (&l[..i], STD_HOUR12, &l[i + 1..]),
            b'4' => return (&l[..i], STD_MINUTE, &l[i + 1..]),
            b'5' => return (&l[..i], STD_SECOND, &l[i + 1..]),
            b'P' => {
                if n >= i + 2 && l[i + 1] == b'M' {
                    return (&l[..i], STD_PM, &l[i + 2..]);
                }
            }
            b'p' => {
                if n >= i + 2 && l[i + 1] == b'm' {
                    return (&l[..i], STD_PM_LOWER, &l[i + 2..]);
                }
            }
            b'-' => {
                if has(i, b"-070000") {
                    return (&l[..i], STD_NUM_SECONDS_TZ, &l[i + 7..]);
                }
                if has(i, b"-07:00:00") {
                    return (&l[..i], STD_NUM_COLON_SECONDS_TZ, &l[i + 9..]);
                }
                if has(i, b"-0700") {
                    return (&l[..i], STD_NUM_TZ, &l[i + 5..]);
                }
                if has(i, b"-07:00") {
                    return (&l[..i], STD_NUM_COLON_TZ, &l[i + 6..]);
                }
                if has(i, b"-07") {
                    return (&l[..i], STD_NUM_SHORT_TZ, &l[i + 3..]);
                }
            }
            b'Z' => {
                if has(i, b"Z070000") {
                    return (&l[..i], STD_ISO8601_SECONDS_TZ, &l[i + 7..]);
                }
                if has(i, b"Z07:00:00") {
                    return (&l[..i], STD_ISO8601_COLON_SECONDS_TZ, &l[i + 9..]);
                }
                if has(i, b"Z0700") {
                    return (&l[..i], STD_ISO8601_TZ, &l[i + 5..]);
                }
                if has(i, b"Z07:00") {
                    return (&l[..i], STD_ISO8601_COLON_TZ, &l[i + 6..]);
                }
                if has(i, b"Z07") {
                    return (&l[..i], STD_ISO8601_SHORT_TZ, &l[i + 3..]);
                }
            }
            c @ (b'.' | b',') if i + 1 < n && (l[i + 1] == b'0' || l[i + 1] == b'9') => {
                let ch = l[i + 1];
                let mut j = i + 1;
                while j < n && l[j] == ch {
                    j += 1;
                }
                if !is_digit_at(l, j) {
                    let code = if l[i + 1] == b'9' {
                        STD_FRAC_SECOND9
                    } else {
                        STD_FRAC_SECOND0
                    };
                    let std = std_frac_second(code, (j - (i + 1)) as i64, c);
                    return (&l[..i], std, &l[j..]);
                }
            }
            _ => {}
        }
    }
    (layout, 0, b"")
}

fn std_frac_second(code: i64, n: i64, c: u8) -> i64 {
    if c == b'.' {
        return code | ((n & 0xfff) << STD_ARG_SHIFT);
    }
    code | ((n & 0xfff) << STD_ARG_SHIFT) | (1 << STD_SEPARATOR_SHIFT)
}

fn digits_len(std: i64) -> i64 {
    (std >> STD_ARG_SHIFT) & 0xfff
}

fn separator(std: i64) -> u8 {
    if (std >> STD_SEPARATOR_SHIFT) == 0 {
        b'.'
    } else {
        b','
    }
}

fn append_int(b: &mut Vec<u8>, x: i64, width: i64) {
    let mut u = x as u64;
    if x < 0 {
        b.push(b'-');
        u = (x as u64).wrapping_neg();
    }
    let utod = |u: u64| b'0' + u as u8;
    if width == 2 && u < 100 {
        b.push(utod(u / 10));
        b.push(utod(u % 10));
        return;
    }
    if width == 4 && u < 10000 {
        b.push(utod(u / 1000));
        b.push(utod(u / 100 % 10));
        b.push(utod(u / 10 % 10));
        b.push(utod(u % 10));
        return;
    }
    let mut n: i64 = if u == 0 { 1 } else { 0 };
    let mut u2 = u;
    while u2 > 0 {
        n += 1;
        u2 /= 10;
    }
    for _ in 0..(width - n).max(0) {
        b.push(b'0');
    }
    let digits = u.to_string();
    b.extend_from_slice(digits.as_bytes());
}

fn append_nano(b: &mut Vec<u8>, nanosec: i64, std: i64) {
    let trim = std & STD_MASK == STD_FRAC_SECOND9;
    let n = digits_len(std);
    if trim && (n == 0 || nanosec == 0) {
        return;
    }
    let dot = separator(std);
    b.push(dot);
    append_int(b, nanosec, 9);
    if n < 9 {
        let keep = b.len() + n as usize - 9;
        b.truncate(keep);
    }
    if trim {
        while b.last() == Some(&b'0') {
            b.pop();
        }
        if b.last() == Some(&dot) {
            b.pop();
        }
    }
}

/// `time`'s own `quote` (non-ASCII and control bytes as `\x..`).
pub fn time_quote(s: &[u8]) -> String {
    let mut buf = String::from("\"");
    let mut i = 0usize;
    while i < s.len() {
        let (c, width) = decode_rune(&s[i..]);
        if c >= 0x80 || c < u32::from(b' ') {
            for &x in &s[i..i + width] {
                buf.push_str("\\x");
                buf.push(char::from(b"0123456789abcdef"[usize::from(x >> 4)]));
                buf.push(char::from(b"0123456789abcdef"[usize::from(x & 0xF)]));
            }
        } else {
            if c == u32::from(b'"') || c == u32::from(b'\\') {
                buf.push('\\');
            }
            buf.push(char::from(c as u8));
        }
        i += width;
    }
    buf.push('"');
    buf
}

/// Decode one rune like Go's `range` over a string (invalid -> U+FFFD, 1).
pub fn decode_rune(s: &[u8]) -> (u32, usize) {
    let n = match s.first() {
        None => return (0xFFFD, 0),
        Some(b) if *b < 0x80 => return (u32::from(*b), 1),
        Some(b) if b & 0xE0 == 0xC0 => 2,
        Some(b) if b & 0xF0 == 0xE0 => 3,
        Some(b) if b & 0xF8 == 0xF0 => 4,
        _ => return (0xFFFD, 1),
    };
    if s.len() < n {
        return (0xFFFD, 1);
    }
    match std::str::from_utf8(&s[..n]) {
        Ok(st) => match st.chars().next() {
            Some(c) => (c as u32, n),
            None => (0xFFFD, 1),
        },
        Err(_) => (0xFFFD, 1),
    }
}

// ---- Parse ----

/// (sign, hours, minutes, seconds, rest) of a numeric zone offset.
type TzParts<'a> = (u8, &'a [u8], &'a [u8], &'a [u8], &'a [u8]);

struct ParseError {
    layout: Vec<u8>,
    value: Vec<u8>,
    layout_elem: Vec<u8>,
    value_elem: Vec<u8>,
    message: String,
}

impl ParseError {
    fn error(&self) -> String {
        if self.message.is_empty() {
            return format!(
                "parsing time {} as {}: cannot parse {} as {}",
                time_quote(&self.value),
                time_quote(&self.layout),
                time_quote(&self.value_elem),
                time_quote(&self.layout_elem)
            );
        }
        format!("parsing time {}{}", time_quote(&self.value), self.message)
    }
}

fn perr(layout: &[u8], value: &[u8], le: &[u8], ve: &[u8], msg: String) -> String {
    ParseError {
        layout: layout.to_vec(),
        value: value.to_vec(),
        layout_elem: le.to_vec(),
        value_elem: ve.to_vec(),
        message: msg,
    }
    .error()
}

fn lookup_tab<'a>(tab: &[&str], val: &'a [u8]) -> Option<(i64, &'a [u8])> {
    for (i, v) in tab.iter().enumerate() {
        let v = v.as_bytes();
        if val.len() >= v.len() && match_ci(&val[..v.len()], v) {
            return Some((i as i64, &val[v.len()..]));
        }
    }
    None
}

fn match_ci(s1: &[u8], s2: &[u8]) -> bool {
    for (c1, c2) in s1.iter().zip(s2.iter()) {
        let (mut c1, mut c2) = (*c1, *c2);
        if c1 != c2 {
            c1 |= b'a' - b'A';
            c2 |= b'a' - b'A';
            if c1 != c2 || !c1.is_ascii_lowercase() {
                return false;
            }
        }
    }
    true
}

fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit_at(s, 0) {
        return None;
    }
    if !is_digit_at(s, 1) {
        if fixed {
            return None;
        }
        return Some((i64::from(s[0] - b'0'), &s[1..]));
    }
    Some((
        i64::from(s[0] - b'0') * 10 + i64::from(s[1] - b'0'),
        &s[2..],
    ))
}

fn getnum3(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    let mut n = 0i64;
    let mut i = 0;
    while i < 3 && is_digit_at(s, i) {
        n = n * 10 + i64::from(s[i] - b'0');
        i += 1;
    }
    if i == 0 || (fixed && i != 3) {
        return None;
    }
    Some((n, &s[i..]))
}

fn cutspace(s: &[u8]) -> &[u8] {
    let mut s = s;
    while s.first() == Some(&b' ') {
        s = &s[1..];
    }
    s
}

fn skip<'a>(value: &'a [u8], prefix: &[u8]) -> Result<&'a [u8], &'a [u8]> {
    let mut value = value;
    let mut prefix = prefix;
    while !prefix.is_empty() {
        if prefix[0] == b' ' {
            if !value.is_empty() && value[0] != b' ' {
                return Err(value);
            }
            prefix = cutspace(prefix);
            value = cutspace(value);
            continue;
        }
        if value.is_empty() || value[0] != prefix[0] {
            return Err(value);
        }
        prefix = &prefix[1..];
        value = &value[1..];
    }
    Ok(value)
}

/// `leadingInt`: Err on overflow.
fn leading_int(s: &[u8]) -> Result<(u64, &[u8]), ()> {
    let mut x: u64 = 0;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            break;
        }
        if x > (1u64 << 63) / 10 {
            return Err(());
        }
        x = x * 10 + u64::from(c - b'0');
        if x > 1u64 << 63 {
            return Err(());
        }
        i += 1;
    }
    Ok((x, &s[i..]))
}

fn time_atoi(s: &[u8]) -> Option<i64> {
    let mut s = s;
    let mut neg = false;
    if let Some(&c) = s.first()
        && (c == b'-' || c == b'+')
    {
        neg = c == b'-';
        s = &s[1..];
    }
    let (q, rem) = leading_int(s).ok()?;
    if !rem.is_empty() {
        return None;
    }
    let x = q as i64;
    Some(if neg { x.wrapping_neg() } else { x })
}

fn parse_nanoseconds(value: &[u8], nbytes: usize) -> Result<(i64, &'static str), ()> {
    if !matches!(value.first(), Some(b'.' | b',')) {
        return Err(());
    }
    let (value, nbytes) = if nbytes > 10 {
        (&value[..10], 10)
    } else {
        (value, nbytes)
    };
    let mut ns = time_atoi(&value[1..nbytes]).ok_or(())?;
    if ns < 0 {
        return Ok((ns, "fractional second"));
    }
    for _ in 0..(10 - nbytes) {
        ns *= 10;
    }
    Ok((ns, ""))
}

fn parse_time_zone(value: &[u8]) -> Option<usize> {
    if value.len() < 3 {
        return None;
    }
    if value.len() >= 4 && (&value[..4] == b"ChST" || &value[..4] == b"MeST") {
        return Some(4);
    }
    if &value[..3] == b"GMT" {
        return Some(parse_gmt(value));
    }
    if value[0] == b'+' || value[0] == b'-' {
        let l = parse_signed_offset(value);
        return if l > 0 { Some(l) } else { None };
    }
    let mut n_upper = 0;
    while n_upper < 6 {
        if n_upper >= value.len() {
            break;
        }
        let c = value[n_upper];
        if !c.is_ascii_uppercase() {
            break;
        }
        n_upper += 1;
    }
    match n_upper {
        0 | 1 | 2 | 6 => None,
        5 => (value[4] == b'T').then_some(5),
        4 => (value[3] == b'T' || &value[..4] == b"WITA").then_some(4),
        3 => Some(3),
        _ => None,
    }
}

fn parse_gmt(value: &[u8]) -> usize {
    let v = &value[3..];
    if v.is_empty() {
        return 3;
    }
    3 + parse_signed_offset(v)
}

fn parse_signed_offset(value: &[u8]) -> usize {
    let sign = value[0];
    if sign != b'-' && sign != b'+' {
        return 0;
    }
    let Ok((x, rem)) = leading_int(&value[1..]) else {
        return 0;
    };
    if value.len() - 1 == rem.len() {
        return 0;
    }
    if x > 23 {
        return 0;
    }
    value.len() - rem.len()
}

/// `time.Parse`
pub fn parse(layout: &[u8], value: &[u8]) -> Result<Time, String> {
    let local = local_loc();
    if (layout == RFC3339.as_bytes() || layout == RFC3339_NANO.as_bytes())
        && let Some(t) = parse_rfc3339(value, &local)
    {
        return Ok(t);
    }
    parse_impl(layout, value, &utc_loc(), &local)
}

/// `time.ParseInLocation`
pub fn parse_in_location(layout: &[u8], value: &[u8], loc: &Arc<Location>) -> Result<Time, String> {
    if (layout == RFC3339.as_bytes() || layout == RFC3339_NANO.as_bytes())
        && let Some(t) = parse_rfc3339(value, loc)
    {
        return Ok(t);
    }
    parse_impl(layout, value, loc, loc)
}

fn parse_rfc3339(s: &[u8], local: &Arc<Location>) -> Option<Time> {
    let ok = std::cell::Cell::new(true);
    let parse_uint = |s: &[u8], min: i64, max: i64| -> i64 {
        let mut x = 0i64;
        for &c in s {
            if !c.is_ascii_digit() {
                ok.set(false);
                return min;
            }
            x = x * 10 + i64::from(c - b'0');
        }
        if x < min || max < x {
            ok.set(false);
            return min;
        }
        x
    };
    if s.len() < 19 {
        return None;
    }
    let year = parse_uint(&s[0..4], 0, 9999);
    let month = parse_uint(&s[5..7], 1, 12);
    let day = parse_uint(&s[8..10], 1, days_in(month, year));
    let hour = parse_uint(&s[11..13], 0, 23);
    let min = parse_uint(&s[14..16], 0, 59);
    let sec = parse_uint(&s[17..19], 0, 59);
    if !ok.get()
        || !(s[4] == b'-' && s[7] == b'-' && s[10] == b'T' && s[13] == b':' && s[16] == b':')
    {
        return None;
    }
    let mut s = &s[19..];
    let mut nsec = 0;
    if s.len() >= 2 && s[0] == b'.' && is_digit_at(s, 1) {
        let mut n = 2;
        while n < s.len() && is_digit_at(s, n) {
            n += 1;
        }
        nsec = parse_nanoseconds(s, n).map(|r| r.0).unwrap_or(0);
        s = &s[n..];
    }
    let mut t = date(year, month, day, hour, min, sec, nsec, &utc_loc());
    if s.len() != 1 || s[0] != b'Z' {
        if s.len() != 6 {
            return None;
        }
        let hr = parse_uint(&s[1..3], 0, 23);
        let mm = parse_uint(&s[4..6], 0, 59);
        if !ok.get() || !((s[0] == b'-' || s[0] == b'+') && s[3] == b':') {
            return None;
        }
        let mut zone_offset = (hr * 60 + mm) * 60;
        if s[0] == b'-' {
            zone_offset = -zone_offset;
        }
        t.add_sec(-zone_offset);
        if local.lookup(t.unix_sec()).1 == zone_offset {
            t.set_loc(local.clone());
        } else {
            t.set_loc(fixed_zone("", zone_offset));
        }
    }
    Some(t)
}

#[allow(clippy::too_many_lines)]
fn parse_impl(
    layout: &[u8],
    value: &[u8],
    default_location: &Arc<Location>,
    local: &Arc<Location>,
) -> Result<Time, String> {
    let (alayout, avalue) = (layout, value);
    let mut layout = layout;
    let mut value = value;
    let mut range_err = "";
    let mut am_set = false;
    let mut pm_set = false;
    let mut year = 0i64;
    let mut month = -1i64;
    let mut day = -1i64;
    let mut yday = -1i64;
    let mut hour = 0i64;
    let mut min = 0i64;
    let mut sec = 0i64;
    let mut nsec = 0i64;
    let mut z: Option<Arc<Location>> = None;
    let mut zone_offset = -1i64;
    let mut zone_name: Vec<u8> = Vec::new();
    loop {
        let (prefix, std, suffix) = next_std_chunk(layout);
        let stdstr = &layout[prefix.len()..layout.len() - suffix.len()];
        value = match skip(value, prefix) {
            Ok(v) => v,
            Err(v) => return Err(perr(alayout, avalue, prefix, v, String::new())),
        };
        if std == 0 {
            if !value.is_empty() {
                return Err(perr(
                    alayout,
                    avalue,
                    b"",
                    value,
                    format!(": extra text: {}", time_quote(value)),
                ));
            }
            break;
        }
        layout = suffix;
        let hold = value;
        let mut bad = false;
        match std & STD_MASK {
            STD_YEAR => {
                if value.len() < 2 {
                    bad = true;
                } else {
                    let p = &value[..2];
                    value = &value[2..];
                    match time_atoi(p) {
                        Some(y) => year = if y >= 69 { y + 1900 } else { y + 2000 },
                        None => bad = true,
                    }
                }
            }
            STD_LONG_YEAR => {
                if value.len() < 4 || !is_digit_at(value, 0) {
                    bad = true;
                } else {
                    let p = &value[..4];
                    value = &value[4..];
                    match time_atoi(p) {
                        Some(y) => year = y,
                        None => bad = true,
                    }
                }
            }
            STD_MONTH | STD_LONG_MONTH => {
                let tab: &[&str] = if std & STD_MASK == STD_MONTH {
                    &SHORT_MONTH_NAMES
                } else {
                    &LONG_MONTH_NAMES
                };
                match lookup_tab(tab, value) {
                    Some((m, rest)) => {
                        month = m + 1;
                        value = rest;
                    }
                    None => {
                        month = 0;
                        bad = true;
                    }
                }
            }
            STD_NUM_MONTH | STD_ZERO_MONTH => match getnum(value, std == STD_ZERO_MONTH) {
                Some((m, rest)) => {
                    month = m;
                    value = rest;
                    if month <= 0 || 12 < month {
                        range_err = "month";
                    }
                }
                None => {
                    month = 0;
                    bad = true;
                }
            },
            STD_WEEK_DAY | STD_LONG_WEEK_DAY => {
                let tab: &[&str] = if std & STD_MASK == STD_WEEK_DAY {
                    &SHORT_DAY_NAMES
                } else {
                    &LONG_DAY_NAMES
                };
                match lookup_tab(tab, value) {
                    Some((_, rest)) => value = rest,
                    None => bad = true,
                }
            }
            STD_DAY | STD_UNDER_DAY | STD_ZERO_DAY => {
                if std == STD_UNDER_DAY && value.first() == Some(&b' ') {
                    value = &value[1..];
                }
                match getnum(value, std == STD_ZERO_DAY) {
                    Some((d, rest)) => {
                        day = d;
                        value = rest;
                    }
                    None => {
                        day = 0;
                        bad = true;
                    }
                }
            }
            STD_UNDER_YEAR_DAY | STD_ZERO_YEAR_DAY => {
                for _ in 0..2 {
                    if std == STD_UNDER_YEAR_DAY && value.first() == Some(&b' ') {
                        value = &value[1..];
                    }
                }
                match getnum3(value, std == STD_ZERO_YEAR_DAY) {
                    Some((d, rest)) => {
                        yday = d;
                        value = rest;
                    }
                    None => {
                        yday = 0;
                        bad = true;
                    }
                }
            }
            STD_HOUR => {
                match getnum(value, false) {
                    Some((h, rest)) => {
                        hour = h;
                        value = rest;
                    }
                    None => {
                        hour = 0;
                        bad = true;
                    }
                }
                if !(0..24).contains(&hour) {
                    range_err = "hour";
                }
            }
            STD_HOUR12 | STD_ZERO_HOUR12 => {
                match getnum(value, std == STD_ZERO_HOUR12) {
                    Some((h, rest)) => {
                        hour = h;
                        value = rest;
                    }
                    None => {
                        hour = 0;
                        bad = true;
                    }
                }
                if !(0..=12).contains(&hour) {
                    range_err = "hour";
                }
            }
            STD_MINUTE | STD_ZERO_MINUTE => {
                match getnum(value, std == STD_ZERO_MINUTE) {
                    Some((m, rest)) => {
                        min = m;
                        value = rest;
                    }
                    None => {
                        min = 0;
                        bad = true;
                    }
                }
                if !(0..60).contains(&min) {
                    range_err = "minute";
                }
            }
            STD_SECOND | STD_ZERO_SECOND => match getnum(value, std == STD_ZERO_SECOND) {
                Some((s, rest)) => {
                    sec = s;
                    value = rest;
                    if !(0..60).contains(&sec) {
                        range_err = "second";
                    } else if value.len() >= 2
                        && matches!(value[0], b'.' | b',')
                        && is_digit_at(value, 1)
                    {
                        let (_, nstd, _) = next_std_chunk(layout);
                        let nstd = nstd & STD_MASK;
                        if nstd != STD_FRAC_SECOND0 && nstd != STD_FRAC_SECOND9 {
                            let mut n = 2;
                            while n < value.len() && is_digit_at(value, n) {
                                n += 1;
                            }
                            match parse_nanoseconds(value, n) {
                                Ok((ns, re)) => {
                                    nsec = ns;
                                    if !re.is_empty() {
                                        range_err = re;
                                    }
                                }
                                Err(()) => bad = true,
                            }
                            value = &value[n..];
                        }
                    }
                }
                None => {
                    sec = 0;
                    bad = true;
                }
            },
            STD_PM | STD_PM_LOWER => {
                if value.len() < 2 {
                    bad = true;
                } else {
                    let p = &value[..2];
                    value = &value[2..];
                    let (pm, am): (&[u8], &[u8]) = if std == STD_PM {
                        (b"PM", b"AM")
                    } else {
                        (b"pm", b"am")
                    };
                    if p == pm {
                        pm_set = true;
                    } else if p == am {
                        am_set = true;
                    } else {
                        bad = true;
                    }
                }
            }
            STD_ISO8601_TZ
            | STD_ISO8601_SHORT_TZ
            | STD_ISO8601_COLON_TZ
            | STD_ISO8601_SECONDS_TZ
            | STD_ISO8601_COLON_SECONDS_TZ
            | STD_NUM_TZ
            | STD_NUM_SHORT_TZ
            | STD_NUM_COLON_TZ
            | STD_NUM_SECONDS_TZ
            | STD_NUM_COLON_SECONDS_TZ => {
                let iso = matches!(
                    std,
                    STD_ISO8601_TZ
                        | STD_ISO8601_SHORT_TZ
                        | STD_ISO8601_COLON_TZ
                        | STD_ISO8601_SECONDS_TZ
                        | STD_ISO8601_COLON_SECONDS_TZ
                );
                if iso && value.first() == Some(&b'Z') {
                    value = &value[1..];
                    z = Some(utc_loc());
                } else {
                    let parts: Option<TzParts> = if std == STD_ISO8601_COLON_TZ
                        || std == STD_NUM_COLON_TZ
                    {
                        if value.len() < 6 || value[3] != b':' {
                            None
                        } else {
                            Some((value[0], &value[1..3], &value[4..6], b"00", &value[6..]))
                        }
                    } else if std == STD_NUM_SHORT_TZ || std == STD_ISO8601_SHORT_TZ {
                        if value.len() < 3 {
                            None
                        } else {
                            Some((value[0], &value[1..3], b"00", b"00", &value[3..]))
                        }
                    } else if std == STD_ISO8601_COLON_SECONDS_TZ || std == STD_NUM_COLON_SECONDS_TZ
                    {
                        if value.len() < 9 || value[3] != b':' || value[6] != b':' {
                            None
                        } else {
                            Some((
                                value[0],
                                &value[1..3],
                                &value[4..6],
                                &value[7..9],
                                &value[9..],
                            ))
                        }
                    } else if std == STD_ISO8601_SECONDS_TZ || std == STD_NUM_SECONDS_TZ {
                        if value.len() < 7 {
                            None
                        } else {
                            Some((
                                value[0],
                                &value[1..3],
                                &value[3..5],
                                &value[5..7],
                                &value[7..],
                            ))
                        }
                    } else if value.len() < 5 {
                        None
                    } else {
                        Some((value[0], &value[1..3], &value[3..5], b"00", &value[5..]))
                    };
                    match parts {
                        None => bad = true,
                        Some((sign, h, m, s, rest)) => {
                            value = rest;
                            let mut hr = 0;
                            let mut mm = 0;
                            let mut ss = 0;
                            match getnum(h, true) {
                                Some((x, _)) => {
                                    hr = x;
                                    match getnum(m, true) {
                                        Some((y, _)) => {
                                            mm = y;
                                            match getnum(s, true) {
                                                Some((w, _)) => ss = w,
                                                None => bad = true,
                                            }
                                        }
                                        None => bad = true,
                                    }
                                }
                                None => bad = true,
                            }
                            if hr > 24 {
                                range_err = "time zone offset hour";
                            }
                            if mm > 60 {
                                range_err = "time zone offset minute";
                            }
                            if ss > 60 {
                                range_err = "time zone offset second";
                            }
                            zone_offset = (hr * 60 + mm) * 60 + ss;
                            match sign {
                                b'+' => {}
                                b'-' => zone_offset = -zone_offset,
                                _ => bad = true,
                            }
                        }
                    }
                }
            }
            STD_TZ => {
                if value.len() >= 3 && &value[..3] == b"UTC" {
                    z = Some(utc_loc());
                    value = &value[3..];
                } else {
                    match parse_time_zone(value) {
                        Some(n) => {
                            zone_name = value[..n].to_vec();
                            value = &value[n..];
                        }
                        None => bad = true,
                    }
                }
            }
            STD_FRAC_SECOND0 => {
                let ndigit = 1 + digits_len(std) as usize;
                if value.len() < ndigit {
                    bad = true;
                } else {
                    match parse_nanoseconds(value, ndigit) {
                        Ok((ns, re)) => {
                            nsec = ns;
                            if !re.is_empty() {
                                range_err = re;
                            }
                        }
                        Err(()) => bad = true,
                    }
                    value = &value[ndigit..];
                }
            }
            STD_FRAC_SECOND9 => {
                if value.len() < 2 || !matches!(value[0], b'.' | b',') || !value[1].is_ascii_digit()
                {
                    // nothing
                } else {
                    let mut i = 0;
                    while i + 1 < value.len() && value[i + 1].is_ascii_digit() {
                        i += 1;
                    }
                    match parse_nanoseconds(value, 1 + i) {
                        Ok((ns, re)) => {
                            nsec = ns;
                            if !re.is_empty() {
                                range_err = re;
                            }
                        }
                        Err(()) => bad = true,
                    }
                    value = &value[1 + i..];
                }
            }
            _ => {}
        }
        if !range_err.is_empty() {
            return Err(perr(
                alayout,
                avalue,
                stdstr,
                value,
                format!(": {range_err} out of range"),
            ));
        }
        if bad {
            return Err(perr(alayout, avalue, stdstr, hold, String::new()));
        }
    }
    if pm_set && hour < 12 {
        hour += 12;
    } else if am_set && hour == 12 {
        hour = 0;
    }
    if yday >= 0 {
        let mut d = 0;
        let mut m = 0;
        if is_leap(year) {
            if yday == 31 + 29 {
                m = 2;
                d = 29;
            } else if yday > 31 + 29 {
                yday -= 1;
            }
        }
        if !(1..=365).contains(&yday) {
            return Err(perr(
                alayout,
                avalue,
                b"",
                value,
                ": day-of-year out of range".into(),
            ));
        }
        if m == 0 {
            m = (yday - 1) / 31 + 1;
            if days_before(m + 1) < yday {
                m += 1;
            }
            d = yday - days_before(m);
        }
        if month >= 0 && month != m {
            return Err(perr(
                alayout,
                avalue,
                b"",
                value,
                ": day-of-year does not match month".into(),
            ));
        }
        month = m;
        if day >= 0 && day != d {
            return Err(perr(
                alayout,
                avalue,
                b"",
                value,
                ": day-of-year does not match day".into(),
            ));
        }
        day = d;
    } else {
        if month < 0 {
            month = 1;
        }
        if day < 0 {
            day = 1;
        }
    }
    if day < 1 || day > days_in(month, year) {
        return Err(perr(
            alayout,
            avalue,
            b"",
            value,
            ": day out of range".into(),
        ));
    }
    if let Some(z) = z {
        return Ok(date(year, month, day, hour, min, sec, nsec, &z));
    }
    if zone_offset != -1 {
        let mut t = date(year, month, day, hour, min, sec, nsec, &utc_loc());
        t.add_sec(-zone_offset);
        let (name, offset, ..) = local.lookup(t.unix_sec());
        if offset == zone_offset && (zone_name.is_empty() || name.as_bytes() == zone_name) {
            t.set_loc(local.clone());
            return Ok(t);
        }
        t.set_loc(fixed_zone(
            &String::from_utf8_lossy(&zone_name),
            zone_offset,
        ));
        return Ok(t);
    }
    if !zone_name.is_empty() {
        let mut t = date(year, month, day, hour, min, sec, nsec, &utc_loc());
        let zn = String::from_utf8_lossy(&zone_name).into_owned();
        if let Some(offset) = local.lookup_name(&zn, t.unix_sec()) {
            t.add_sec(-offset);
            t.set_loc(local.clone());
            return Ok(t);
        }
        let mut offset = 0;
        if zone_name.len() > 3 && &zone_name[..3] == b"GMT" {
            offset = time_atoi(&zone_name[3..]).unwrap_or(0) * 3600;
        }
        t.set_loc(fixed_zone(&zn, offset));
        return Ok(t);
    }
    Ok(date(
        year,
        month,
        day,
        hour,
        min,
        sec,
        nsec,
        default_location,
    ))
}

// ---- ParseDuration ----

fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let mut i = 0;
    let mut x: u64 = 0;
    let mut scale = 1.0f64;
    let mut overflow = false;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            break;
        }
        i += 1;
        if overflow {
            continue;
        }
        if x > (i64::MAX as u64) / 10 {
            overflow = true;
            continue;
        }
        let y = x * 10 + u64::from(c - b'0');
        if y > 1u64 << 63 {
            overflow = true;
            continue;
        }
        x = y;
        scale *= 10.0;
    }
    (x, scale, &s[i..])
}

/// `time.ParseDuration`
pub fn parse_duration(s: &[u8]) -> Result<i64, String> {
    let orig = s;
    let err = |m: &str| format!("time: {m} {}", time_quote(orig));
    let mut s = s;
    let mut d: u64 = 0;
    let mut neg = false;
    if let Some(&c) = s.first()
        && (c == b'-' || c == b'+')
    {
        neg = c == b'-';
        s = &s[1..];
    }
    if s == b"0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(err("invalid duration"));
    }
    while !s.is_empty() {
        let mut f: u64 = 0;
        let mut scale = 1.0f64;
        if !(s[0] == b'.' || s[0].is_ascii_digit()) {
            return Err(err("invalid duration"));
        }
        let pl = s.len();
        let (mut v, rest) = leading_int(s).map_err(|()| err("invalid duration"))?;
        s = rest;
        let pre = pl != s.len();
        let mut post = false;
        if s.first() == Some(&b'.') {
            s = &s[1..];
            let pl = s.len();
            let (ff, sc, rest) = leading_fraction(s);
            f = ff;
            scale = sc;
            s = rest;
            post = pl != s.len();
        }
        if !pre && !post {
            return Err(err("invalid duration"));
        }
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            if c == b'.' || c.is_ascii_digit() {
                break;
            }
            i += 1;
        }
        if i == 0 {
            return Err(err("missing unit in duration"));
        }
        let u = &s[..i];
        s = &s[i..];
        let unit: u64 = match u {
            b"ns" => 1,
            b"us" => 1000,
            _ if u == "µs".as_bytes() || u == "μs".as_bytes() => 1000,
            b"ms" => 1_000_000,
            b"s" => 1_000_000_000,
            b"m" => 60_000_000_000,
            b"h" => 3_600_000_000_000,
            _ => {
                return Err(err(&format!("unknown unit {} in duration", time_quote(u))));
            }
        };
        if v > (1u64 << 63) / unit {
            return Err(err("invalid duration"));
        }
        v *= unit;
        if f > 0 {
            v = v.wrapping_add((f as f64 * (unit as f64 / scale)) as u64);
            if v > 1u64 << 63 {
                return Err(err("invalid duration"));
            }
        }
        d = d.wrapping_add(v);
        if d > 1u64 << 63 {
            return Err(err("invalid duration"));
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    if d > i64::MAX as u64 {
        return Err(err("invalid duration"));
    }
    Ok(d as i64)
}

// ---- Location loading ----

const PLATFORM_ZONE_SOURCES: [&str; 4] = [
    "/usr/share/zoneinfo/",
    "/usr/share/lib/zoneinfo/",
    "/usr/lib/locale/TZ/",
    "/etc/zoneinfo",
];

/// The tzdata Go embeds with `-tags timetzdata` (`$GOROOT/lib/time/zoneinfo.zip`
/// of the toolchain tbls is built with).
static EMBEDDED_ZIP: &[u8] = include_bytes!("../data/zoneinfo.zip");

enum LoadErr {
    NotFound,
    Msg(String),
}

/// Go's `syscall.Errno.Error()` strings for the errors file reads can hit.
fn errno_text(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::InvalidInput && e.raw_os_error().is_none() {
        return "invalid argument".into();
    }
    match e.raw_os_error() {
        // The running platform's table (`gosys`: zerrors_linux/darwin, FormatMessage).
        Some(n) => gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}")),
        None => e.to_string(),
    }
}

/// `err == syscall.ENOENT` (the running OS's number; `ERROR_FILE_NOT_FOUND` on windows).
fn is_enoent(e: &std::io::Error) -> bool {
    e.raw_os_error().map(i64::from) == Some(gosys::errno::consts::ENOENT)
}

/// The OS path of a Go path string carried with [`crate::gobytes`] escapes: its bytes on Unix
/// (Go passes the string's bytes to the system call); on Windows Go converts the string to
/// UTF-16, each invalid byte becoming U+FFFD, as the lossy conversion does.
fn os_path(name: &str) -> std::path::PathBuf {
    let b = crate::gobytes::unesc(name);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&b))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(String::from_utf8_lossy(&b).into_owned())
    }
}

/// A Go string from the environment (`syscall.Getenv`): its bytes on Unix, the UTF-16
/// value converted with U+FFFD for unpaired surrogates elsewhere; as escaped text.
fn env_text(v: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        crate::gobytes::esc(v.as_bytes())
    }
    #[cfg(not(unix))]
    {
        v.to_string_lossy().into_owned()
    }
}

fn read_file(name: &str) -> Result<Vec<u8>, LoadErr> {
    use std::io::Read;
    let mut f = match std::fs::File::open(os_path(name)) {
        Ok(f) => f,
        Err(e) if is_enoent(&e) => return Err(LoadErr::NotFound),
        Err(e) => return Err(LoadErr::Msg(errno_text(&e))),
    };
    let mut ret = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => ret.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if is_enoent(&e) {
                    return Err(LoadErr::NotFound);
                }
                return Err(LoadErr::Msg(errno_text(&e)));
            }
        }
        if ret.len() > 10 << 20 {
            return Err(LoadErr::Msg(format!("time: file {name} is too large")));
        }
    }
    Ok(ret)
}

fn get4(b: &[u8]) -> usize {
    if b.len() < 4 {
        return 0;
    }
    usize::from(b[0]) | usize::from(b[1]) << 8 | usize::from(b[2]) << 16 | usize::from(b[3]) << 24
}

fn get2(b: &[u8]) -> usize {
    if b.len() < 2 {
        return 0;
    }
    usize::from(b[0]) | usize::from(b[1]) << 8
}

/// Look `name` up in an uncompressed zip (Go's `loadTzinfoFromZip`).
fn zip_lookup(z: &[u8], name: &[u8], zipname: &str) -> Result<Vec<u8>, LoadErr> {
    let corrupt = || LoadErr::Msg(format!("corrupt zip file {zipname}"));
    if z.len() < 22 {
        return Err(corrupt());
    }
    let tail = &z[z.len() - 22..];
    if get4(tail) != 0x0605_4b50 {
        return Err(corrupt());
    }
    let n = get2(&tail[10..]);
    let size = get4(&tail[12..]);
    let off = get4(&tail[16..]);
    let mut buf = z.get(off..off + size).ok_or_else(corrupt)?;
    for _ in 0..n {
        if get4(buf) != 0x0201_4b50 || buf.len() < 46 {
            break;
        }
        let meth = get2(&buf[10..]);
        let size = get4(&buf[24..]);
        let namelen = get2(&buf[28..]);
        let xlen = get2(&buf[30..]);
        let fclen = get2(&buf[32..]);
        let off = get4(&buf[42..]);
        let zname = buf.get(46..46 + namelen).ok_or_else(corrupt)?;
        let next = buf.get(46 + namelen + xlen + fclen..).ok_or_else(corrupt)?;
        if zname != name {
            buf = next;
            continue;
        }
        if meth != 0 {
            return Err(LoadErr::Msg(format!(
                "unsupported compression for {} in {zipname}",
                crate::gobytes::esc(name)
            )));
        }
        let h = z.get(off..off + 30 + namelen).ok_or_else(corrupt)?;
        if get4(h) != 0x0403_4b50
            || get2(&h[8..]) != meth
            || get2(&h[26..]) != namelen
            || &h[30..30 + namelen] != name
        {
            return Err(corrupt());
        }
        let xlen = get2(&h[28..]);
        let start = off + 30 + namelen + xlen;
        return z
            .get(start..start + size)
            .map(<[u8]>::to_vec)
            .ok_or_else(corrupt);
    }
    Err(LoadErr::NotFound)
}

fn load_tzinfo_from_dir_or_zip(dir: &str, name: &str) -> Result<Vec<u8>, LoadErr> {
    if dir.len() > 4 && dir.ends_with(".zip") {
        // loadTzinfoFromZip: an open error is returned as is; any read error after that
        // (a directory, EIO) is `corrupt zip file` (preadn).
        let mut f = match std::fs::File::open(os_path(dir)) {
            Ok(f) => f,
            Err(e) if is_enoent(&e) => return Err(LoadErr::NotFound),
            Err(e) => return Err(LoadErr::Msg(errno_text(&e))),
        };
        let mut data = Vec::new();
        if std::io::Read::read_to_end(&mut f, &mut data).is_err() {
            return Err(LoadErr::Msg(format!("corrupt zip file {dir}")));
        }
        return zip_lookup(&data, &crate::gobytes::unesc(name), dir);
    }
    let path = if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    };
    if path.contains('\0') {
        return Err(LoadErr::Msg("invalid argument".into()));
    }
    read_file(&path)
}

fn load_location(name: &str, sources: &[&str]) -> Result<Location, String> {
    let mut first_err: Option<String> = None;
    for source in sources {
        match load_tzinfo_from_dir_or_zip(source, name) {
            Ok(data) => match load_location_from_tzdata(name, &data) {
                Ok(z) => return Ok(z),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            },
            Err(LoadErr::NotFound) => {}
            Err(LoadErr::Msg(m)) => {
                if first_err.is_none() {
                    first_err = Some(m);
                }
            }
        }
    }
    match zip_lookup(EMBEDDED_ZIP, &crate::gobytes::unesc(name), "") {
        Ok(data) => match load_location_from_tzdata(name, &data) {
            Ok(z) => return Ok(z),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        },
        Err(LoadErr::NotFound) => {}
        Err(LoadErr::Msg(m)) => {
            if first_err.is_none() {
                first_err = Some(m);
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    Err(format!("unknown time zone {name}"))
}

/// `time.LoadLocation`
pub fn load_location_named(name: &[u8]) -> Result<Arc<Location>, String> {
    load_location_with(name, std::env::var_os("ZONEINFO").as_deref())
}

/// `time.LoadLocation` with the given `ZONEINFO` value (Go reads it at each call).
fn load_location_with(
    name: &[u8],
    zoneinfo: Option<&std::ffi::OsStr>,
) -> Result<Arc<Location>, String> {
    if name.is_empty() || name == b"UTC" {
        return Ok(utc_loc());
    }
    if name == b"Local" {
        return Ok(local_loc());
    }
    if name.windows(2).any(|w| w == b"..") || name[0] == b'/' || name[0] == b'\\' {
        return Err("time: invalid location name".into());
    }
    // Names and paths that are not UTF-8 are carried with escapes and opened with Go's bytes.
    let name = crate::gobytes::esc(name);
    let name = name.as_str();
    let mut first_err: Option<String> = None;
    if let Some(zi) = zoneinfo {
        let zi = env_text(zi);
        if !zi.is_empty() {
            match load_tzinfo_from_dir_or_zip(&zi, name) {
                // A parse error is dropped: Go's `firstErr = err` here assigns the outer
                // (nil) `err` of loadTzinfoFromDirOrZip, so the zone is looked up on and a
                // miss reports `unknown time zone`.
                Ok(data) => {
                    if let Ok(z) = load_location_from_tzdata(name, &data) {
                        return Ok(Arc::new(z));
                    }
                }
                Err(LoadErr::NotFound) => {}
                Err(LoadErr::Msg(m)) => first_err = Some(m),
            }
        }
    }
    match load_location(name, &PLATFORM_ZONE_SOURCES) {
        Ok(z) => Ok(Arc::new(z)),
        Err(e) => Err(first_err.unwrap_or(e)),
    }
}

fn init_local() -> Location {
    match std::env::var_os("TZ") {
        None => local_for_tz(None),
        Some(tz) => local_for_tz(Some(&env_text(&tz))),
    }
}

/// A `Local` location loaded the way Go would for the given `TZ` value
/// (`None`: TZ unset).
pub fn local_for_tz(tz: Option<&str>) -> Location {
    let utc_named = || Location {
        name: "UTC".into(),
        ..Location::default()
    };
    match tz {
        None => match load_location("localtime", &["/etc"]) {
            Ok(mut z) => {
                z.name = "Local".into();
                z
            }
            Err(_) => utc_named(),
        },
        Some(tz) => {
            let tz = tz.strip_prefix(':').unwrap_or(tz);
            if tz.starts_with('/') {
                if let Ok(mut z) = load_location(tz, &[""]) {
                    z.name = if tz == "/etc/localtime" {
                        "Local".into()
                    } else {
                        tz.to_string()
                    };
                    return z;
                }
            } else if !tz.is_empty()
                && tz != "UTC"
                && let Ok(z) = load_location(tz, &PLATFORM_ZONE_SOURCES)
            {
                return z;
            }
            utc_named()
        }
    }
}

struct DataIo<'a> {
    p: &'a [u8],
    error: bool,
}

impl<'a> DataIo<'a> {
    fn read(&mut self, n: usize) -> &'a [u8] {
        if self.p.len() < n {
            self.p = &[];
            self.error = true;
            return &[];
        }
        let (a, b) = self.p.split_at(n);
        self.p = b;
        a
    }
    fn big4(&mut self) -> Option<u32> {
        let p = self.read(4);
        if p.len() < 4 {
            self.error = true;
            return None;
        }
        Some(u32::from_be_bytes([p[0], p[1], p[2], p[3]]))
    }
    fn big8(&mut self) -> Option<u64> {
        let a = self.big4();
        let b = self.big4();
        match (a, b) {
            (Some(a), Some(b)) => Some(u64::from(a) << 32 | u64::from(b)),
            _ => {
                self.error = true;
                None
            }
        }
    }
    fn byte(&mut self) -> Option<u8> {
        let p = self.read(1);
        if p.is_empty() {
            self.error = true;
            return None;
        }
        Some(p[0])
    }
}

fn byte_string(p: &[u8]) -> String {
    let p = match p.iter().position(|&b| b == 0) {
        Some(i) => &p[..i],
        None => p,
    };
    crate::gobytes::esc(p)
}

/// `time.LoadLocationFromTZData`
pub fn load_location_from_tzdata(name: &str, data: &[u8]) -> Result<Location, String> {
    let bad = || "malformed time zone information".to_string();
    let mut d = DataIo {
        p: data,
        error: false,
    };
    if d.read(4) != b"TZif" {
        return Err(bad());
    }
    let p = d.read(16);
    if p.len() != 16 {
        return Err(bad());
    }
    let version = match p[0] {
        0 => 1,
        b'2' => 2,
        b'3' => 3,
        _ => return Err(bad()),
    };
    let mut n = [0usize; 6];
    for v in n.iter_mut() {
        *v = d.big4().ok_or_else(bad)? as usize;
    }
    let (nutclocal, nstdwall, nleap, ntime, nzone, nchar) = (0, 1, 2, 3, 4, 5);
    let mut is64 = false;
    if version > 1 {
        let skip = n[ntime] * 4
            + n[ntime]
            + n[nzone] * 6
            + n[nchar]
            + n[nleap] * 8
            + n[nstdwall]
            + n[nutclocal]
            + 4
            + 16;
        d.read(skip);
        is64 = true;
        for v in n.iter_mut() {
            *v = d.big4().ok_or_else(bad)? as usize;
        }
    }
    let size = if is64 { 8 } else { 4 };
    let mut txtimes = DataIo {
        p: d.read(n[ntime] * size),
        error: false,
    };
    let txzones = d.read(n[ntime]);
    let mut zonedata = DataIo {
        p: d.read(n[nzone] * 6),
        error: false,
    };
    let abbrev = d.read(n[nchar]);
    d.read(n[nleap] * (size + 4));
    let isstd = d.read(n[nstdwall]);
    let isutc = d.read(n[nutclocal]);
    if d.error {
        return Err(bad());
    }
    let rest = std::mem::take(&mut d.p);
    let mut extend = String::new();
    if rest.len() > 2 && rest[0] == b'\n' && rest[rest.len() - 1] == b'\n' {
        extend = crate::gobytes::esc(&rest[1..rest.len() - 1]);
    }
    let nz = n[nzone];
    if nz == 0 {
        return Err(bad());
    }
    let mut zones = Vec::with_capacity(nz);
    for _ in 0..nz {
        let off = zonedata.big4().ok_or_else(bad)?;
        let isdst = zonedata.byte().ok_or_else(bad)?;
        let b = zonedata.byte().ok_or_else(bad)?;
        if usize::from(b) >= abbrev.len() {
            return Err(bad());
        }
        zones.push(Zone {
            name: byte_string(&abbrev[usize::from(b)..]),
            offset: i64::from(off as i32),
            is_dst: isdst != 0,
        });
    }
    let mut tx = Vec::with_capacity(n[ntime]);
    for (i, &idx) in txzones.iter().enumerate().take(n[ntime]) {
        let when = if !is64 {
            i64::from(txtimes.big4().ok_or_else(bad)? as i32)
        } else {
            txtimes.big8().ok_or_else(bad)? as i64
        };
        if usize::from(idx) >= zones.len() {
            return Err(bad());
        }
        tx.push(ZoneTrans {
            when,
            index: idx,
            isstd: isstd.get(i).is_some_and(|b| *b != 0),
            isutc: isutc.get(i).is_some_and(|b| *b != 0),
        });
    }
    if tx.is_empty() {
        tx.push(ZoneTrans {
            when: ALPHA,
            index: 0,
            isstd: false,
            isutc: false,
        });
    }
    let mut l = Location {
        name: name.to_string(),
        zone: zones,
        tx,
        extend,
        cache_start: 0,
        cache_end: 0,
        cache_zone: None,
    };
    let sec = now_unix_sec();
    for i in 0..l.tx.len() {
        if l.tx[i].when <= sec && (i + 1 == l.tx.len() || sec < l.tx[i + 1].when) {
            l.cache_start = l.tx[i].when;
            l.cache_end = OMEGA;
            l.cache_zone = Some(l.zone[usize::from(l.tx[i].index)].clone());
            if i + 1 < l.tx.len() {
                l.cache_end = l.tx[i + 1].when;
            } else if !l.extend.is_empty()
                && let Some((name, offset, estart, eend, is_dst)) =
                    tzset(&l.extend, l.cache_start, sec)
            {
                l.cache_start = estart;
                l.cache_end = eend;
                l.cache_zone = Some(Zone {
                    name,
                    offset,
                    is_dst,
                });
            }
            break;
        }
    }
    Ok(l)
}

fn now_unix_sec() -> i64 {
    let clock = CTX
        .with(|c| c.borrow().as_ref().and_then(|c| c.clock))
        .unwrap_or(real_clock);
    clock().sec
}

pub fn check_nil_location<T>() -> VResult<T> {
    panic("time: missing Location in call to Time.In".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's loadTzinfoFromZip: once the file opens, a failing read (here a directory) is
    /// `corrupt zip file`, not the errno; a missing file is a miss.
    #[test]
    fn zip_read_errors_are_corrupt_zip() {
        let d = std::env::temp_dir().join(format!("tbls-expr-zip-{}", std::process::id()));
        let zip = d.join("z.zip");
        std::fs::create_dir_all(&zip).ok();
        let zip = zip.to_string_lossy().into_owned();
        let got = match load_tzinfo_from_dir_or_zip(&zip, "Asia/Tokyo") {
            Err(LoadErr::Msg(m)) => Some(m),
            _ => None,
        };
        assert_eq!(got, Some(format!("corrupt zip file {zip}")));
        let missing = d.join("missing.zip").to_string_lossy().into_owned();
        assert!(matches!(
            load_tzinfo_from_dir_or_zip(&missing, "Asia/Tokyo"),
            Err(LoadErr::NotFound)
        ));
        std::fs::remove_dir_all(&d).ok();
    }

    /// Go passes the bytes of `ZONEINFO` and of the zone name to the system call: a zone
    /// file under a directory whose name is not UTF-8, itself named with bytes that are not
    /// UTF-8, loads; the location's name is those bytes.
    #[cfg(unix)]
    #[test]
    fn non_utf8_zoneinfo_and_name() {
        use std::os::unix::ffi::OsStrExt;
        let base = std::env::temp_dir().join(format!("tbls-expr-zi-{}", std::process::id()));
        let dir = base.join(std::ffi::OsStr::from_bytes(b"zone\xffinfo"));
        std::fs::create_dir_all(&dir).ok();
        let tokyo = zip_lookup(EMBEDDED_ZIP, b"Asia/Tokyo", "")
            .ok()
            .unwrap_or_default();
        assert!(!tokyo.is_empty());
        std::fs::write(dir.join(std::ffi::OsStr::from_bytes(b"T\xffk")), &tokyo).ok();
        let zi = dir.as_os_str();
        let l = load_location_with(b"T\xffk", Some(zi));
        assert_eq!(
            l.as_ref().map(|l| crate::gobytes::unesc(l.name())).ok(),
            Some(b"T\xffk".to_vec())
        );
        // A miss reports the name's bytes.
        let e = load_location_with(b"N\xffo", Some(zi))
            .err()
            .unwrap_or_default();
        assert_eq!(
            crate::gobytes::unesc(&e),
            b"unknown time zone N\xffo".to_vec()
        );
        std::fs::remove_dir_all(&base).ok();
    }
}
