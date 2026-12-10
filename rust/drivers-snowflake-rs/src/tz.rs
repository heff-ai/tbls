//! Go's `time.Local` offset for a Unix time (only for log timestamps): `TZ` unset reads
//! `/etc/localtime`, `TZ=""` or `UTC` is UTC, `TZ=Area/City` (or `:Area/City`, or an
//! absolute path) reads the TZif file from the usual zoneinfo directories. Times past the
//! last transition use the TZif footer's POSIX rule.

pub fn local_offset(unix: i64) -> i64 {
    match std::env::var("TZ") {
        Err(_) => tzif_offset("/etc/localtime", unix).unwrap_or(0),
        Ok(v) => {
            let v = v.strip_prefix(':').unwrap_or(&v).to_string();
            if v.is_empty() || v == "UTC" {
                return 0;
            }
            if v.starts_with('/') {
                return tzif_offset(&v, unix).unwrap_or(0);
            }
            for dir in [
                "/usr/share/zoneinfo/",
                "/usr/share/lib/zoneinfo/",
                "/usr/lib/locale/TZ/",
                "/etc/zoneinfo/",
            ] {
                if let Some(o) = tzif_offset(&format!("{dir}{v}"), unix) {
                    return o;
                }
            }
            0
        }
    }
}

fn be32(b: &[u8], at: usize) -> Option<i64> {
    b.get(at..at + 4)
        .map(|s| i64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])))
}

fn be64(b: &[u8], at: usize) -> Option<i64> {
    b.get(at..at + 8).map(|s| {
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        i64::from_be_bytes(a)
    })
}

fn tzif_offset(path: &str, unix: i64) -> Option<i64> {
    let data = std::fs::read(path).ok()?;
    parse_tzif(&data, unix)
}

/// The UTC offset at `unix` from TZif data.
pub fn parse_tzif(data: &[u8], unix: i64) -> Option<i64> {
    if data.get(0..4)? != b"TZif" {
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
    // [isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt]
    let c1 = counts(0)?;
    let v1_len = c1[3] * 5 + c1[4] * 6 + c1[5] + c1[2] * 8 + c1[1] + c1[0];
    let (base, c, tsize) = if version >= b'2' {
        let b2 = 44 + v1_len;
        (b2, counts(b2)?, 8)
    } else {
        (0, c1, 4)
    };
    let [isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt] = c;
    let mut p = base + 44;
    let mut times = Vec::with_capacity(timecnt);
    for i in 0..timecnt {
        times.push(if tsize == 8 {
            be64(data, p + i * 8)?
        } else {
            be32(data, p + i * 4)?
        });
    }
    p += timecnt * tsize;
    let idx: Vec<usize> = data
        .get(p..p + timecnt)?
        .iter()
        .map(|&b| b as usize)
        .collect();
    p += timecnt;
    let mut offsets = Vec::with_capacity(typecnt);
    for i in 0..typecnt {
        offsets.push(be32(data, p + i * 6)?);
    }
    p += typecnt * 6 + charcnt + leapcnt * (tsize + 4) + isstdcnt + isutcnt;
    if times.is_empty() || unix < *times.first()? {
        // Go uses the first non-DST type (simplified: the first type).
        if times.is_empty()
            && version >= b'2'
            && let Some(o) = footer_offset(data.get(p..)?, unix)
        {
            return Some(o);
        }
        return offsets.first().copied();
    }
    let last = *times.last()?;
    if unix >= last
        && version >= b'2'
        && let Some(o) = footer_offset(data.get(p..)?, unix)
    {
        return Some(o);
    }
    let i = times.partition_point(|&t| t <= unix);
    let ty = *idx.get(i.checked_sub(1)?)?;
    offsets.get(ty).copied()
}

fn footer_offset(footer: &[u8], unix: i64) -> Option<i64> {
    let s = std::str::from_utf8(footer).ok()?;
    let rule = s.strip_prefix('\n')?.split('\n').next()?;
    posix_offset(rule, unix)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn name(&mut self) -> Option<()> {
        if self.peek()? == b'<' {
            while self.peek()? != b'>' {
                self.i += 1;
            }
            self.i += 1;
        } else {
            let st = self.i;
            while self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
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
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        std::str::from_utf8(self.s.get(st..self.i)?)
            .ok()?
            .parse()
            .ok()
    }
    /// `[+-]hh[:mm[:ss]]` in seconds.
    fn offset(&mut self) -> Option<i64> {
        let mut sign = 1;
        match self.peek() {
            Some(b'+') => self.i += 1,
            Some(b'-') => {
                sign = -1;
                self.i += 1;
            }
            _ => {}
        }
        let mut v = self.num()? * 3600;
        if self.peek() == Some(b':') {
            self.i += 1;
            v += self.num()? * 60;
            if self.peek() == Some(b':') {
                self.i += 1;
                v += self.num()?;
            }
        }
        Some(sign * v)
    }
}

enum Rule {
    /// Mm.w.d
    M(i64, i64, i64),
    /// Jn (1-based, no leap day)
    J(i64),
    /// n (0-based)
    N(i64),
}

fn parse_rule(p: &mut P) -> Option<(Rule, i64)> {
    let r = match p.peek()? {
        b'M' => {
            p.i += 1;
            let m = p.num()?;
            p.i += 1;
            let w = p.num()?;
            p.i += 1;
            let d = p.num()?;
            Rule::M(m, w, d)
        }
        b'J' => {
            p.i += 1;
            Rule::J(p.num()?)
        }
        _ => Rule::N(p.num()?),
    };
    let mut t = 7200;
    if p.peek() == Some(b'/') {
        p.i += 1;
        t = p.offset()?;
    }
    Some((r, t))
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Seconds since the start of `year` (local standard/dst time) when the rule fires.
fn rule_time(r: &Rule, year: i64) -> i64 {
    let day = match *r {
        Rule::J(n) => {
            let mut d = n - 1;
            if is_leap(year) && n >= 60 {
                d += 1;
            }
            d
        }
        Rule::N(n) => n,
        Rule::M(m, w, d) => {
            let first = days_from_civil(year, m, 1);
            let wday_first = (first + 4).rem_euclid(7); // 1970-01-01 was a Thursday
            let mut day = (d - wday_first).rem_euclid(7);
            day += (w - 1) * 7;
            let mdays = [
                31,
                if is_leap(year) { 29 } else { 28 },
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
            let len = mdays.get((m - 1) as usize).copied().unwrap_or(31);
            while day >= len {
                day -= 7;
            }
            first - days_from_civil(year, 1, 1) + day
        }
    };
    day * 86_400
}

/// The offset of a POSIX TZ string (`std offset [dst [offset] [,rule,rule]]`) at `unix`.
pub fn posix_offset(rule: &str, unix: i64) -> Option<i64> {
    let mut p = P {
        s: rule.as_bytes(),
        i: 0,
    };
    p.name()?;
    let std_off = -p.offset()?;
    if p.peek().is_none() {
        return Some(std_off);
    }
    p.name()?;
    let dst_off = match p.peek() {
        Some(b',') | None => std_off + 3600,
        _ => -p.offset()?,
    };
    if p.peek() != Some(b',') {
        return Some(std_off);
    }
    p.i += 1;
    let (start, st) = parse_rule(&mut p)?;
    if p.peek() != Some(b',') {
        return None;
    }
    p.i += 1;
    let (end, et) = parse_rule(&mut p)?;
    let (year, _, _) = crate::log::civil_from_days((unix + std_off).div_euclid(86_400));
    let year_start = days_from_civil(year, 1, 1) * 86_400;
    let start_utc = year_start + rule_time(&start, year) + st - std_off;
    let end_utc = year_start + rule_time(&end, year) + et - dst_off;
    let in_dst = if start_utc < end_utc {
        unix >= start_utc && unix < end_utc
    } else {
        !(unix >= end_utc && unix < start_utc)
    };
    Some(if in_dst { dst_off } else { std_off })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix() {
        // 2026-07-01 12:00 UTC: New York is in DST (-4h); 2026-12-10: standard (-5h).
        assert_eq!(
            posix_offset("EST5EDT,M3.2.0,M11.1.0", 1_782_907_200),
            Some(-4 * 3600)
        );
        assert_eq!(
            posix_offset("EST5EDT,M3.2.0,M11.1.0", 1_796_904_000),
            Some(-5 * 3600)
        );
        assert_eq!(posix_offset("JST-9", 0), Some(9 * 3600));
        assert_eq!(posix_offset("<+0530>-5:30", 0), Some(5 * 3600 + 1800));
        // Southern hemisphere (DST across the year boundary).
        assert_eq!(
            posix_offset("AEST-10AEDT,M10.1.0,M4.1.0/3", 1_796_904_000),
            Some(11 * 3600)
        );
    }
}
