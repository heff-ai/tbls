//! The date and time functions of date.c (SQLite 3.54.1): `julianday`, `unixepoch`, `date`,
//! `time`, `datetime`, `strftime`, `timediff`, `current_date`, `current_time`,
//! `current_timestamp`, with every modifier. `'now'` is the statement's current time (one
//! value per evaluation, as `sqlite3StmtCurrentTime` caches it), `localtime`/`utc` use the C
//! library's `localtime_r` rules ([`super::localtime`]).

use super::Engine;
use super::value::{V, atof, is_space, real_same_as_int};
use crate::Error;

/// date.c's `DateTime`.
#[derive(Debug, Clone, Copy, Default)]
struct DateTime {
    i_jd: i64,
    y: i32,
    m_: i32,
    d: i32,
    h: i32,
    m: i32,
    tz: i32,
    s: f64,
    valid_jd: bool,
    valid_ymd: bool,
    valid_hms: bool,
    n_floor: i32,
    raw_s: bool,
    is_error: bool,
    use_subsec: bool,
    is_utc: bool,
    is_local: bool,
}

fn at(z: &[u8], i: usize) -> u8 {
    z.get(i).copied().unwrap_or(0)
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// `sqlite3StrICmp` of a C string with an ASCII literal.
fn stricmp(z: &[u8], lit: &str) -> bool {
    z.len() == lit.len() && z.eq_ignore_ascii_case(lit.as_bytes())
}

/// `sqlite3_strnicmp(z, lit, n)` with n = lit.len().
fn strnicmp(z: &[u8], lit: &str) -> bool {
    z.len() >= lit.len()
        && z.get(..lit.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(lit.as_bytes()))
}

/// `getDigits`: `fmt` is a list of (digits, min, max, next separator or 0).
fn get_digits(z: &[u8], fmt: &[(usize, i32, i32, u8)], out: &mut [i32]) -> usize {
    let mut cnt = 0;
    let mut i = 0usize;
    for (k, &(n, min, max, next)) in fmt.iter().enumerate() {
        let mut val = 0i32;
        for _ in 0..n {
            let c = at(z, i);
            if !is_digit(c) {
                return cnt;
            }
            val = val * 10 + i32::from(c - b'0');
            i += 1;
        }
        if val < min || val > max || (next != 0 && next != at(z, i)) {
            return cnt;
        }
        if let Some(o) = out.get_mut(k) {
            *o = val;
        }
        i += 1;
        cnt += 1;
        if next == 0 {
            break;
        }
    }
    cnt
}

const F_YMD4: [(usize, i32, i32, u8); 3] = [(4, 0, 14712, b'-'), (2, 1, 12, b'-'), (2, 1, 31, 0)];
const F_HM: [(usize, i32, i32, u8); 2] = [(2, 0, 24, b':'), (2, 0, 59, 0)];
const F_HM_TZ: [(usize, i32, i32, u8); 2] = [(2, 0, 14, b':'), (2, 0, 59, 0)];
const F_S: [(usize, i32, i32, u8); 1] = [(2, 0, 59, 0)];

/// `parseTimezone`: non-zero (true) on a parse error.
fn parse_timezone(z: &[u8], p: &mut DateTime) -> bool {
    let mut i = 0;
    while is_space(at(z, i)) {
        i += 1;
    }
    p.tz = 0;
    let c = at(z, i);
    let sgn: i32;
    if c == b'-' {
        sgn = -1;
    } else if c == b'+' {
        sgn = 1;
    } else if c == b'Z' || c == b'z' {
        i += 1;
        p.is_local = false;
        p.is_utc = true;
        while is_space(at(z, i)) {
            i += 1;
        }
        return at(z, i) != 0;
    } else {
        return c != 0;
    }
    i += 1;
    let mut v = [0i32; 2];
    if get_digits(z.get(i..).unwrap_or_default(), &F_HM_TZ, &mut v) != 2 {
        return true;
    }
    i += 5;
    p.tz = sgn * (v[1] + v[0] * 60);
    if p.tz == 0 {
        p.is_local = false;
        p.is_utc = true;
    }
    while is_space(at(z, i)) {
        i += 1;
    }
    at(z, i) != 0
}

/// `parseHhMmSs`: true on a parse error.
fn parse_hh_mm_ss(z: &[u8], p: &mut DateTime) -> bool {
    let mut v = [0i32; 2];
    if get_digits(z, &F_HM, &mut v) != 2 {
        return true;
    }
    let (h, m) = (v[0], v[1]);
    let mut i = 5;
    let s: i32;
    let mut ms = 0.0f64;
    if at(z, i) == b':' {
        i += 1;
        let mut sv = [0i32; 1];
        if get_digits(z.get(i..).unwrap_or_default(), &F_S, &mut sv) != 1 {
            return true;
        }
        s = sv[0];
        i += 2;
        if at(z, i) == b'.' && is_digit(at(z, i + 1)) {
            let mut scale = 1.0f64;
            i += 1;
            while is_digit(at(z, i)) {
                ms = ms * 10.0 + f64::from(at(z, i) - b'0');
                scale *= 10.0;
                i += 1;
            }
            ms /= scale;
            if ms > 0.999 {
                ms = 0.999;
            }
        }
    } else {
        s = 0;
    }
    if h == 24 && (m != 0 || s != 0 || ms != 0.0) {
        return true;
    }
    p.valid_jd = false;
    p.raw_s = false;
    p.valid_hms = true;
    p.h = h;
    p.m = m;
    p.s = f64::from(s) + ms;
    parse_timezone(z.get(i..).unwrap_or_default(), p)
}

fn datetime_error(p: &mut DateTime) {
    *p = DateTime {
        is_error: true,
        ..DateTime::default()
    };
}

/// `computeJD`.
fn compute_jd(p: &mut DateTime) {
    if p.valid_jd {
        return;
    }
    let (mut y, mut m, d);
    if p.valid_ymd {
        y = p.y;
        m = p.m_;
        d = p.d;
    } else {
        y = 2000;
        m = 1;
        let mut dd = 1;
        if p.valid_hms && p.h == 24 {
            p.h = 0;
            dd = 2;
        }
        d = dd;
    }
    if !(-4713..=9999).contains(&y) || p.raw_s {
        datetime_error(p);
        return;
    }
    if m <= 2 {
        y -= 1;
        m += 12;
    }
    let a = (y + 4800) / 100;
    let b = 38 - a + (a / 4);
    let x1 = 36525 * (y + 4716) / 100;
    let x2 = 306001 * (m + 1) / 10000;
    p.i_jd = ((f64::from(x1 + x2 + d + b) - 1524.5) * 86_400_000.0) as i64;
    p.valid_jd = true;
    if p.valid_hms {
        p.i_jd +=
            i64::from(p.h) * 3_600_000 + i64::from(p.m) * 60_000 + (p.s * 1000.0 + 0.5) as i64;
        if p.tz != 0 {
            p.i_jd -= i64::from(p.tz) * 60_000;
            p.valid_ymd = false;
            p.valid_hms = false;
            p.tz = 0;
            p.is_utc = true;
            p.is_local = false;
        }
    }
}

/// `daysOfMonth`.
fn days_of_month(y: i32, m: i32) -> i32 {
    if (0..31).contains(&m) && (1i32 << m) & 0x15aa != 0 {
        31
    } else if m != 2 {
        30
    } else if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
        29
    } else {
        28
    }
}

/// `computeFloor`.
fn compute_floor(p: &mut DateTime) {
    let mx = days_of_month(p.y, p.m_);
    p.n_floor = if p.d > mx { p.d - mx } else { 0 };
}

/// `parseYyyyMmDd`: true on a parse error.
fn parse_yyyy_mm_dd(z: &[u8], p: &mut DateTime) -> bool {
    let (z, neg) = match z.first() {
        Some(b'-') => (z.get(1..).unwrap_or_default(), true),
        _ => (z, false),
    };
    let mut v = [0i32; 3];
    if get_digits(z, &F_YMD4, &mut v) != 3 {
        return true;
    }
    let (mut y, mut m, mut d) = (v[0], v[1], v[2]);
    let mut i = 10;
    while is_space(at(z, i)) || at(z, i) == b'T' {
        i += 1;
    }
    let rest = z.get(i..).unwrap_or_default();
    if !parse_hh_mm_ss(rest, p) {
        if p.h == 24 {
            let mx = days_of_month(y, m);
            p.h = 0;
            d += 1;
            if d > mx {
                d -= mx;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    } else if at(rest, 0) == 0 {
        p.valid_hms = false;
    } else {
        return true;
    }
    p.valid_jd = false;
    p.valid_ymd = true;
    p.y = if neg { -y } else { y };
    p.m_ = m;
    p.d = d;
    compute_floor(p);
    if p.tz != 0 {
        compute_jd(p);
    }
    false
}

fn clear_ymd_hms_tz(p: &mut DateTime) {
    p.valid_ymd = false;
    p.valid_hms = false;
    p.tz = 0;
}

/// `setDateTimeToCurrent`.
fn set_to_current(eng: &Engine, p: &mut DateTime) -> bool {
    p.i_jd = eng.current_time_ms();
    if p.i_jd > 0 {
        p.valid_jd = true;
        p.is_utc = true;
        p.is_local = false;
        clear_ymd_hms_tz(p);
        false
    } else {
        true
    }
}

/// `setRawDateNumber`.
fn set_raw_date_number(p: &mut DateTime, r: f64) {
    p.s = r;
    p.raw_s = true;
    if (0.0..5_373_484.5).contains(&r) {
        p.i_jd = (r * 86_400_000.0 + 0.5) as i64;
        p.valid_jd = true;
    }
}

/// `parseDateOrTime`: true on an error.
fn parse_date_or_time(eng: &Engine, z: &[u8], p: &mut DateTime) -> bool {
    if !parse_yyyy_mm_dd(z, p) {
        return false;
    }
    if !parse_hh_mm_ss(z, p) {
        return false;
    }
    if stricmp(z, "now") {
        return set_to_current(eng, p);
    }
    let (rc, r) = atof(z);
    if rc > 0 {
        set_raw_date_number(p, r);
        return false;
    }
    if stricmp(z, "subsec") || stricmp(z, "subsecond") {
        p.use_subsec = true;
        return set_to_current(eng, p);
    }
    true
}

/// `INT_464269060799999`.
const MAX_JD: i64 = (0x1a640i64 << 32) | 0x1072_fdff;

fn valid_julian_day(i_jd: i64) -> bool {
    (0..=MAX_JD).contains(&i_jd)
}

/// `computeYMD`.
fn compute_ymd(p: &mut DateTime) {
    if p.valid_ymd {
        return;
    }
    if !p.valid_jd {
        p.y = 2000;
        p.m_ = 1;
        p.d = 1;
    } else if !valid_julian_day(p.i_jd) {
        datetime_error(p);
        return;
    } else {
        let z = ((p.i_jd + 43_200_000) / 86_400_000) as i32;
        let alpha = ((f64::from(z) + 32044.75) / 36524.25) as i32 - 52;
        let a = z + 1 + alpha - ((alpha + 100) / 4) + 25;
        let b = a + 1524;
        let c = ((f64::from(b) - 122.1) / 365.25) as i32;
        let d = (36525 * (c & 32767)) / 100;
        let e = (f64::from(b - d) / 30.6001) as i32;
        let x1 = (30.6001 * f64::from(e)) as i32;
        p.d = b - d - x1;
        p.m_ = if e < 14 { e - 1 } else { e - 13 };
        p.y = if p.m_ > 2 { c - 4716 } else { c - 4715 };
    }
    p.valid_ymd = true;
}

/// `computeHMS`.
fn compute_hms(p: &mut DateTime) {
    if p.valid_hms {
        return;
    }
    compute_jd(p);
    let day_ms = ((p.i_jd + 43_200_000) % 86_400_000) as i32;
    p.s = f64::from(day_ms % 60000) / 1000.0;
    let day_min = day_ms / 60000;
    p.m = day_min % 60;
    p.h = day_min / 60;
    p.raw_s = false;
    p.valid_hms = true;
}

fn compute_ymd_hms(p: &mut DateTime) {
    compute_ymd(p);
    compute_hms(p);
}

/// `toLocaltime`.
fn to_localtime(p: &mut DateTime) {
    compute_jd(p);
    let (t, year_diff);
    if p.i_jd < 2_108_667_600 * 100_000 || p.i_jd > 2_130_141_456 * 100_000 {
        let mut x = *p;
        compute_ymd_hms(&mut x);
        year_diff = (2000 + x.y % 4) - x.y;
        x.y += year_diff;
        x.valid_jd = false;
        compute_jd(&mut x);
        t = x.i_jd / 1000 - 21_086_676 * 10_000;
    } else {
        year_diff = 0;
        t = p.i_jd / 1000 - 21_086_676 * 10_000;
    }
    let tm = super::localtime::localtime(t);
    p.y = tm.year - year_diff;
    p.m_ = tm.mon;
    p.d = tm.mday;
    p.h = tm.hour;
    p.m = tm.min;
    p.s = f64::from(tm.sec) + (p.i_jd % 1000) as f64 * 0.001;
    p.valid_ymd = true;
    p.valid_hms = true;
    p.valid_jd = false;
    p.raw_s = false;
    p.tz = 0;
    p.is_error = false;
}

/// `aXformType`: name, limit, seconds per unit.
const XFORM: [(&str, f32, f32); 6] = [
    ("second", 4.6427e+14, 1.0),
    ("minute", 7.7379e+12, 60.0),
    ("hour", 1.2897e+11, 3600.0),
    ("day", 5_373_485.0, 86400.0),
    ("month", 176_546.0, 2_592_000.0),
    ("year", 14713.0, 31_536_000.0),
];

/// `autoAdjustDate`.
fn auto_adjust_date(p: &mut DateTime) {
    if !p.raw_s || p.valid_jd {
        p.raw_s = false;
    } else if p.s >= -21_086_676.0 * 10_000.0 && p.s <= 25_340_230.0 * 10_000.0 + 799.0 {
        let r = p.s * 1000.0 + 210_866_760_000_000.0;
        clear_ymd_hms_tz(p);
        p.i_jd = (r + 0.5) as i64;
        p.valid_jd = true;
        p.raw_s = false;
    }
}

/// `parseModifier`: true on an error.
fn parse_modifier(z: &[u8], p: &mut DateTime, idx: usize) -> bool {
    let mut rc = true;
    match at(z, 0).to_ascii_lowercase() {
        b'a' => {
            if stricmp(z, "auto") {
                if idx > 1 {
                    return true;
                }
                auto_adjust_date(p);
                rc = false;
            }
        }
        b'c' => {
            if stricmp(z, "ceiling") {
                compute_jd(p);
                clear_ymd_hms_tz(p);
                rc = false;
                p.n_floor = 0;
            }
        }
        b'e' => {
            if !strnicmp(z, "end of ") {
                return rc;
            }
            if !p.valid_jd && !p.valid_ymd && !p.valid_hms {
                return rc;
            }
            let z = z.get(7..).unwrap_or_default();
            compute_ymd(p);
            p.valid_hms = true;
            p.h = 23;
            p.m = 59;
            p.s = 59.999;
            p.raw_s = false;
            p.tz = 0;
            p.valid_jd = false;
            if stricmp(z, "month") {
                p.d = 1;
                p.m_ += 1;
                if p.m_ > 12 {
                    p.y += 1;
                    p.m_ = 1;
                }
                compute_floor(p);
                compute_jd(p);
                p.i_jd -= i64::from(p.n_floor + 1) * 86_400_000;
                clear_ymd_hms_tz(p);
                rc = false;
            } else if stricmp(z, "year") {
                p.m_ = 12;
                p.d = 31;
                rc = false;
            } else if stricmp(z, "day") {
                rc = false;
            }
        }
        b'f' => {
            if stricmp(z, "floor") {
                compute_jd(p);
                p.i_jd -= i64::from(p.n_floor) * 86_400_000;
                clear_ymd_hms_tz(p);
                rc = false;
            }
        }
        b'j' => {
            if stricmp(z, "julianday") {
                if idx > 1 {
                    return true;
                }
                if p.valid_jd && p.raw_s {
                    rc = false;
                    p.raw_s = false;
                }
            }
        }
        b'l' => {
            if stricmp(z, "localtime") {
                if !p.is_local {
                    to_localtime(p);
                }
                rc = false;
                p.is_utc = false;
                p.is_local = true;
            }
        }
        b'u' => {
            if stricmp(z, "unixepoch") && p.raw_s {
                if idx > 1 {
                    return true;
                }
                let r = p.s * 1000.0 + 210_866_760_000_000.0;
                if (0.0..464_269_060_800_000.0).contains(&r) {
                    clear_ymd_hms_tz(p);
                    p.i_jd = (r + 0.5) as i64;
                    p.valid_jd = true;
                    p.raw_s = false;
                    rc = false;
                }
            } else if stricmp(z, "utc") {
                if !p.is_utc {
                    compute_jd(p);
                    let orig = p.i_jd;
                    let mut guess = orig;
                    let mut err = 0i64;
                    let mut cnt = 0;
                    loop {
                        let mut new = DateTime::default();
                        guess -= err;
                        new.i_jd = guess;
                        new.valid_jd = true;
                        to_localtime(&mut new);
                        compute_jd(&mut new);
                        err = new.i_jd - orig;
                        let again = err != 0 && cnt < 3;
                        cnt += 1;
                        if !again {
                            break;
                        }
                    }
                    *p = DateTime {
                        i_jd: guess,
                        valid_jd: true,
                        is_utc: true,
                        ..DateTime::default()
                    };
                }
                rc = false;
            }
        }
        b'w' => {
            if strnicmp(z, "weekday ") {
                let rest = z.get(8..).unwrap_or_default();
                let (arc, r) = atof(rest);
                if arc > 0 && (-6.0..=6.0).contains(&r) {
                    let mut n = r as i32;
                    if real_same_as_int(r, i64::from(n)) {
                        compute_ymd_hms(p);
                        p.tz = 0;
                        p.valid_jd = false;
                        compute_jd(p);
                        let mut zz = ((p.i_jd + 129_600_000) / 86_400_000) % 7;
                        if n < 0 {
                            n = -n;
                        }
                        let n = i64::from(n);
                        if zz != n {
                            if zz > n {
                                zz -= 7;
                            }
                            p.i_jd += (n - zz) * 86_400_000;
                            if rest.contains(&b'-') {
                                p.i_jd -= 7 * 86_400_000;
                            }
                        }
                        clear_ymd_hms_tz(p);
                        rc = false;
                    }
                }
            }
        }
        b's' => {
            if !strnicmp(z, "start of ") {
                if stricmp(z, "subsec") || stricmp(z, "subsecond") {
                    p.use_subsec = true;
                    rc = false;
                }
                return rc;
            }
            if !p.valid_jd && !p.valid_ymd && !p.valid_hms {
                return rc;
            }
            let z = z.get(9..).unwrap_or_default();
            compute_ymd(p);
            p.valid_hms = true;
            p.h = 0;
            p.m = 0;
            p.s = 0.0;
            p.raw_s = false;
            p.tz = 0;
            p.valid_jd = false;
            if stricmp(z, "month") {
                p.d = 1;
                rc = false;
            } else if stricmp(z, "year") {
                p.m_ = 1;
                p.d = 1;
                rc = false;
            } else if stricmp(z, "day") {
                rc = false;
            }
        }
        b'+' | b'-' | b'0'..=b'9' => return number_modifier(z, p),
        _ => {}
    }
    rc
}

/// The numeric forms of `parseModifier`: `NNN units`, `(+|-)YYYY-MM-DD[ HH:MM...]`,
/// `(+|-)HH:MM[:SS.FFF]`.
fn number_modifier(z0s: &[u8], p: &mut DateTime) -> bool {
    let mut z = z0s;
    let z0 = at(z, 0);
    let mut n = 1usize;
    let mut tmp = [0i32; 3];
    while at(z, n) != 0 {
        let c = at(z, n);
        if c == b':' || is_space(c) {
            break;
        }
        if c == b'-' {
            if n == 5
                && get_digits(
                    z.get(1..).unwrap_or_default(),
                    &[(4, 0, 14712, 0)],
                    &mut tmp,
                ) == 1
            {
                break;
            }
            if n == 6
                && get_digits(
                    z.get(1..).unwrap_or_default(),
                    &[(5, 0, 14712, 0)],
                    &mut tmp,
                ) == 1
            {
                break;
            }
        }
        n += 1;
    }
    let (arc, r) = atof(z.get(..n).unwrap_or_default());
    if arc <= 0 {
        return true;
    }
    let mut z2: &[u8] = z;
    if at(z, n) == b'-' {
        if z0 != b'+' && z0 != b'-' {
            return true;
        }
        let mut v = [0i32; 3];
        if n == 5 {
            if get_digits(
                z.get(1..).unwrap_or_default(),
                &[(4, 0, 14712, b'-'), (2, 0, 12, b'-'), (2, 0, 31, 0)],
                &mut v,
            ) != 3
            {
                return true;
            }
        } else {
            if get_digits(
                z.get(1..).unwrap_or_default(),
                &[(5, 0, 14712, b'-'), (2, 0, 12, b'-'), (2, 0, 31, 0)],
                &mut v,
            ) != 3
            {
                return true;
            }
            z = z.get(1..).unwrap_or_default();
        }
        let (yy, mm, mut dd) = (v[0], v[1], v[2]);
        if mm >= 12 || dd >= 31 {
            return true;
        }
        compute_ymd_hms(p);
        p.valid_jd = false;
        if z0 == b'-' {
            p.y -= yy;
            p.m_ -= mm;
            dd = -dd;
        } else {
            p.y += yy;
            p.m_ += mm;
        }
        let x = if p.m_ > 0 {
            (p.m_ - 1) / 12
        } else {
            (p.m_ - 12) / 12
        };
        p.y += x;
        p.m_ -= x * 12;
        compute_floor(p);
        compute_jd(p);
        p.valid_hms = false;
        p.valid_ymd = false;
        p.i_jd += i64::from(dd) * 86_400_000;
        if at(z, 11) == 0 {
            return false;
        }
        let mut hm = [0i32; 2];
        if is_space(at(z, 11)) && get_digits(z.get(12..).unwrap_or_default(), &F_HM, &mut hm) == 2 {
            z2 = z.get(12..).unwrap_or_default();
            n = 2;
        } else {
            return true;
        }
    }
    if at(z2, n) == b':' {
        let mut zz = z2;
        if !is_digit(at(zz, 0)) {
            zz = zz.get(1..).unwrap_or_default();
        }
        let mut tx = DateTime::default();
        if parse_hh_mm_ss(zz, &mut tx) {
            return true;
        }
        compute_jd(&mut tx);
        tx.i_jd -= 43_200_000;
        let day = tx.i_jd / 86_400_000;
        tx.i_jd -= day * 86_400_000;
        if z0 == b'-' {
            tx.i_jd = -tx.i_jd;
        }
        compute_jd(p);
        clear_ymd_hms_tz(p);
        p.i_jd += tx.i_jd;
        return false;
    }
    // "+NNN days" and friends.
    let mut z = z.get(n..).unwrap_or_default();
    while is_space(at(z, 0)) {
        z = z.get(1..).unwrap_or_default();
    }
    let mut n = z.len();
    if !(3..=10).contains(&n) {
        return true;
    }
    if at(z, n - 1).eq_ignore_ascii_case(&b's') {
        n -= 1;
    }
    compute_jd(p);
    let rounder = if r < 0.0 { -0.5 } else { 0.5 };
    p.n_floor = 0;
    let mut rc = true;
    let mut r = r;
    for (i, &(name, limit, xform)) in XFORM.iter().enumerate() {
        let limit = f64::from(limit);
        if name.len() == n
            && z.get(..n)
                .is_some_and(|w| w.eq_ignore_ascii_case(name.as_bytes()))
            && r > -limit
            && r < limit
        {
            match i {
                4 => {
                    compute_ymd_hms(p);
                    p.m_ += r as i32;
                    let x = if p.m_ > 0 {
                        (p.m_ - 1) / 12
                    } else {
                        (p.m_ - 12) / 12
                    };
                    p.y += x;
                    p.m_ -= x * 12;
                    compute_floor(p);
                    p.valid_jd = false;
                    r -= f64::from(r as i32);
                }
                5 => {
                    let y = r as i32;
                    compute_ymd_hms(p);
                    p.y += y;
                    compute_floor(p);
                    p.valid_jd = false;
                    r -= f64::from(r as i32);
                }
                _ => {}
            }
            compute_jd(p);
            p.i_jd += (r * 1000.0 * f64::from(xform) + rounder) as i64;
            rc = false;
            break;
        }
    }
    clear_ymd_hms_tz(p);
    rc
}

/// `sqlite3_value_text` as a C string (up to its first NUL).
fn ctext(v: &V) -> Option<Vec<u8>> {
    v.as_text().map(|t| {
        let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
        t.get(..end).map(<[u8]>::to_vec).unwrap_or_default()
    })
}

/// `isDate`: None on an error (the function returns NULL).
fn is_date(eng: &Engine, argv: &[V]) -> Option<DateTime> {
    let mut p = DateTime::default();
    let Some(first) = argv.first() else {
        if set_to_current(eng, &mut p) {
            return None;
        }
        return Some(p);
    };
    match first {
        V::Int(_) | V::Real(_) => set_raw_date_number(&mut p, first.as_real()),
        _ => {
            let z = ctext(first)?;
            if parse_date_or_time(eng, &z, &mut p) {
                return None;
            }
        }
    }
    for (i, a) in argv.iter().enumerate().skip(1) {
        let z = ctext(a)?;
        if parse_modifier(&z, &mut p, i) {
            return None;
        }
    }
    compute_jd(&mut p);
    if p.is_error || !valid_julian_day(p.i_jd) {
        return None;
    }
    if argv.len() == 1 && p.valid_ymd && p.d > 28 {
        p.valid_ymd = false;
    }
    Some(p)
}

fn digit(n: i32) -> u8 {
    b'0' + (n % 10).unsigned_abs() as u8
}

fn ymd_text(x: &DateTime, out: &mut Vec<u8>) {
    if x.y < 0 {
        out.push(b'-');
    }
    let y = x.y.abs();
    out.extend([
        digit(y / 1000),
        digit(y / 100),
        digit(y / 10),
        digit(y),
        b'-',
        digit(x.m_ / 10),
        digit(x.m_),
        b'-',
        digit(x.d / 10),
        digit(x.d),
    ]);
}

fn hms_text(x: &DateTime, out: &mut Vec<u8>) {
    out.extend([
        digit(x.h / 10),
        digit(x.h),
        b':',
        digit(x.m / 10),
        digit(x.m),
        b':',
    ]);
    if x.use_subsec {
        let s = (1000.0 * x.s + 0.5) as i32;
        out.extend([
            digit(s / 10000),
            digit(s / 1000),
            b'.',
            digit(s / 100),
            digit(s / 10),
            digit(s),
        ]);
    } else {
        let s = x.s as i32;
        out.extend([digit(s / 10), digit(s)]);
    }
}

fn days_after_jan01(x: &DateTime) -> i64 {
    let mut j = *x;
    j.valid_jd = false;
    j.m_ = 1;
    j.d = 1;
    compute_jd(&mut j);
    (x.i_jd - j.i_jd + 43_200_000) / 86_400_000
}

fn days_after_monday(x: &DateTime) -> i64 {
    ((x.i_jd + 43_200_000) / 86_400_000) % 7
}

fn days_after_sunday(x: &DateTime) -> i64 {
    ((x.i_jd + 129_600_000) / 86_400_000) % 7
}

/// `sqlite3_str_appendf` with one conversion of SQLite's printf.
fn fmt1(f: &str, v: V) -> Vec<u8> {
    match super::func::printf(&[V::text(f), v]) {
        Ok(V::Text(t)) => t,
        _ => Vec::new(),
    }
}

fn fmt_int(f: &str, n: i64) -> Vec<u8> {
    fmt1(f, V::Int(n))
}

/// `strftime`.
fn strftime(eng: &Engine, argv: &[V]) -> V {
    let Some(fmt) = argv.first().and_then(ctext) else {
        return V::Null;
    };
    let Some(mut x) = is_date(eng, argv.get(1..).unwrap_or_default()) else {
        return V::Null;
    };
    compute_jd(&mut x);
    compute_ymd_hms(&mut x);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < fmt.len() {
        if at(&fmt, i) != b'%' {
            i += 1;
            continue;
        }
        if j < i {
            out.extend_from_slice(fmt.get(j..i).unwrap_or_default());
        }
        i += 1;
        j = i + 1;
        let cf = at(&fmt, i);
        match cf {
            b'd' | b'e' => out.extend(fmt_int(
                if cf == b'd' { "%02d" } else { "%2d" },
                i64::from(x.d),
            )),
            b'f' => {
                let s = if x.s > 59.999 { 59.999 } else { x.s };
                out.extend(fmt1("%06.3f", V::Real(s)));
            }
            b'F' => {
                out.extend(fmt_int("%04d", i64::from(x.y)));
                out.push(b'-');
                out.extend(fmt_int("%02d", i64::from(x.m_)));
                out.push(b'-');
                out.extend(fmt_int("%02d", i64::from(x.d)));
            }
            b'G' | b'g' => {
                let mut y = x;
                y.i_jd += (3 - days_after_monday(&x)) * 86_400_000;
                y.valid_ymd = false;
                compute_ymd(&mut y);
                if cf == b'g' {
                    out.extend(fmt_int("%02d", i64::from(y.y % 100)));
                } else {
                    out.extend(fmt_int("%04d", i64::from(y.y)));
                }
            }
            b'H' | b'k' => out.extend(fmt_int(
                if cf == b'H' { "%02d" } else { "%2d" },
                i64::from(x.h),
            )),
            b'I' | b'l' => {
                let mut h = x.h;
                if h > 12 {
                    h -= 12;
                }
                if h == 0 {
                    h = 12;
                }
                out.extend(fmt_int(
                    if cf == b'I' { "%02d" } else { "%2d" },
                    i64::from(h),
                ));
            }
            b'j' => out.extend(fmt_int("%03d", days_after_jan01(&x) + 1)),
            b'J' => out.extend(fmt1("%.16g", V::Real(x.i_jd as f64 / 86_400_000.0))),
            b'm' => out.extend(fmt_int("%02d", i64::from(x.m_))),
            b'M' => out.extend(fmt_int("%02d", i64::from(x.m))),
            b'p' | b'P' => out.extend_from_slice(match (x.h >= 12, cf == b'p') {
                (true, true) => b"PM",
                (true, false) => b"pm",
                (false, true) => b"AM",
                (false, false) => b"am",
            }),
            b'R' => {
                out.extend(fmt_int("%02d", i64::from(x.h)));
                out.push(b':');
                out.extend(fmt_int("%02d", i64::from(x.m)));
            }
            b's' => {
                if x.use_subsec {
                    out.extend(fmt1(
                        "%.3f",
                        V::Real((x.i_jd - 21_086_676 * 10_000_000) as f64 / 1000.0),
                    ));
                } else {
                    out.extend((x.i_jd / 1000 - 21_086_676 * 10_000).to_string().bytes());
                }
            }
            b'S' => out.extend(fmt_int("%02d", x.s as i64)),
            b'T' => {
                out.extend(fmt_int("%02d", i64::from(x.h)));
                out.push(b':');
                out.extend(fmt_int("%02d", i64::from(x.m)));
                out.push(b':');
                out.extend(fmt_int("%02d", x.s as i64));
            }
            b'u' | b'w' => {
                let mut c = days_after_sunday(&x) as u8 + b'0';
                if c == b'0' && cf == b'u' {
                    c = b'7';
                }
                out.push(c);
            }
            b'U' => out.extend(fmt_int(
                "%02d",
                (days_after_jan01(&x) - days_after_sunday(&x) + 7) / 7,
            )),
            b'V' => {
                let mut y = x;
                y.i_jd += (3 - days_after_monday(&x)) * 86_400_000;
                y.valid_ymd = false;
                compute_ymd(&mut y);
                out.extend(fmt_int("%02d", days_after_jan01(&y) / 7 + 1));
            }
            b'W' => out.extend(fmt_int(
                "%02d",
                (days_after_jan01(&x) - days_after_monday(&x) + 7) / 7,
            )),
            b'Y' => out.extend(fmt_int("%04d", i64::from(x.y))),
            b'%' => out.push(b'%'),
            _ => return V::Null,
        }
        i += 1;
    }
    if j < i {
        out.extend_from_slice(fmt.get(j..i.min(fmt.len())).unwrap_or_default());
    }
    V::Text(out)
}

/// `timediff`.
fn timediff(eng: &Engine, argv: &[V]) -> V {
    let a = argv.first().cloned().unwrap_or(V::Null);
    let b = argv.get(1).cloned().unwrap_or(V::Null);
    let Some(mut d1) = is_date(eng, std::slice::from_ref(&a)) else {
        return V::Null;
    };
    let Some(mut d2) = is_date(eng, std::slice::from_ref(&b)) else {
        return V::Null;
    };
    compute_ymd_hms(&mut d1);
    compute_ymd_hms(&mut d2);
    let sign;
    let (mut y, mut m);
    if d1.i_jd >= d2.i_jd {
        sign = b'+';
        y = d1.y - d2.y;
        if y != 0 {
            d2.y = d1.y;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        m = d1.m_ - d2.m_;
        if m < 0 {
            y -= 1;
            m += 12;
        }
        if m != 0 {
            d2.m_ = d1.m_;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        while d1.i_jd < d2.i_jd {
            m -= 1;
            if m < 0 {
                m = 11;
                y -= 1;
            }
            d2.m_ -= 1;
            if d2.m_ < 1 {
                d2.m_ = 12;
                d2.y -= 1;
            }
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        d1.i_jd -= d2.i_jd;
        d1.i_jd = d1.i_jd.wrapping_add(1_486_995_408 * 100_000);
    } else {
        sign = b'-';
        y = d2.y - d1.y;
        if y != 0 {
            d2.y = d1.y;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        m = d2.m_ - d1.m_;
        if m < 0 {
            y -= 1;
            m += 12;
        }
        if m != 0 {
            d2.m_ = d1.m_;
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        while d1.i_jd > d2.i_jd {
            m -= 1;
            if m < 0 {
                m = 11;
                y -= 1;
            }
            d2.m_ += 1;
            if d2.m_ > 12 {
                d2.m_ = 1;
                d2.y += 1;
            }
            d2.valid_jd = false;
            compute_jd(&mut d2);
        }
        d1.i_jd = d2.i_jd - d1.i_jd;
        d1.i_jd = d1.i_jd.wrapping_add(1_486_995_408 * 100_000);
    }
    clear_ymd_hms_tz(&mut d1);
    compute_ymd_hms(&mut d1);
    let mut out = vec![sign];
    out.extend(fmt_int("%04d", i64::from(y)));
    out.push(b'-');
    out.extend(fmt_int("%02d", i64::from(m)));
    out.push(b'-');
    out.extend(fmt_int("%02d", i64::from(d1.d - 1)));
    out.push(b' ');
    out.extend(fmt_int("%02d", i64::from(d1.h)));
    out.push(b':');
    out.extend(fmt_int("%02d", i64::from(d1.m)));
    out.push(b':');
    out.extend(fmt1("%06.3f", V::Real(d1.s)));
    V::Text(out)
}

pub fn call(eng: &Engine, name: &str, args: &[V]) -> Result<V, Error> {
    let args: &[V] = match name {
        "current_date" | "current_time" | "current_timestamp" => &[],
        _ => args,
    };
    Ok(match name {
        "julianday" => match is_date(eng, args) {
            Some(mut x) => {
                compute_jd(&mut x);
                V::Real(x.i_jd as f64 / 86_400_000.0)
            }
            None => V::Null,
        },
        "unixepoch" => match is_date(eng, args) {
            Some(mut x) => {
                compute_jd(&mut x);
                if x.use_subsec {
                    V::Real((x.i_jd - 21_086_676 * 10_000_000) as f64 / 1000.0)
                } else {
                    V::Int(x.i_jd / 1000 - 21_086_676 * 10_000)
                }
            }
            None => V::Null,
        },
        "datetime" | "current_timestamp" => match is_date(eng, args) {
            Some(mut x) => {
                compute_ymd_hms(&mut x);
                let mut out = Vec::new();
                ymd_text(&x, &mut out);
                out.push(b' ');
                hms_text(&x, &mut out);
                V::Text(out)
            }
            None => V::Null,
        },
        "time" | "current_time" => match is_date(eng, args) {
            Some(mut x) => {
                compute_hms(&mut x);
                let mut out = Vec::new();
                hms_text(&x, &mut out);
                V::Text(out)
            }
            None => V::Null,
        },
        "date" | "current_date" => match is_date(eng, args) {
            Some(mut x) => {
                compute_ymd(&mut x);
                let mut out = Vec::new();
                ymd_text(&x, &mut out);
                V::Text(out)
            }
            None => V::Null,
        },
        "strftime" => {
            if args.is_empty() {
                V::Null
            } else {
                strftime(eng, args)
            }
        }
        "timediff" => timediff(eng, args),
        _ => V::Null,
    })
}
