//! Wall-clock instants and Go's `time.Parse(time.RFC3339, s)` (the generic layout parser
//! of Go 1.27 for that layout, with its exact `*time.ParseError` texts).

use std::time::{SystemTime, UNIX_EPOCH};

/// An instant as Unix nanoseconds (Go's wall clock; monotonic readings are stripped by
/// every comparison the auth libraries make).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(pub i128);

pub const SECOND: i128 = 1_000_000_000;

impl Instant {
    pub fn from_system(t: SystemTime) -> Instant {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Instant(d.as_nanos() as i128),
            Err(e) => Instant(-(e.duration().as_nanos() as i128)),
        }
    }

    pub fn add_secs(self, s: i64) -> Instant {
        Instant(self.0 + i128::from(s) * SECOND)
    }

    pub fn add_nanos(self, n: i128) -> Instant {
        Instant(self.0 + n)
    }

    /// `t.Unix()` (floor division).
    pub fn unix(self) -> i64 {
        let s = self.0.div_euclid(SECOND);
        i64::try_from(s).unwrap_or(if s < 0 { i64::MIN } else { i64::MAX })
    }
}

/// The current time source (injectable for tests).
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::from_system(SystemTime::now())
    }
}

/// Go's `time` package `quote` (used in ParseError texts).
fn tquote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if (c as u32) >= 0x80 || (c as u32) < 0x20 {
            let mut b = [0u8; 4];
            for byte in c.encode_utf8(&mut b).bytes() {
                out.push_str(&format!("\\x{byte:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

const RFC3339: &str = "2006-01-02T15:04:05Z07:00";

fn parse_error(value: &str, layout_elem: &str, value_elem: &str, message: &str) -> String {
    if message.is_empty() {
        format!(
            "parsing time {} as {}: cannot parse {} as {}",
            tquote(value),
            tquote(RFC3339),
            tquote(value_elem),
            tquote(layout_elem)
        )
    } else {
        format!("parsing time {}{}", tquote(value), message)
    }
}

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(|c| c.is_ascii_digit())
}

/// Go `getnum(s, fixed)`.
fn getnum(s: &str, fixed: bool) -> Option<(i64, &str)> {
    let b = s.as_bytes();
    if !is_digit(b, 0) {
        return None;
    }
    let d0 = i64::from(b.first().copied().unwrap_or(b'0') - b'0');
    if !is_digit(b, 1) {
        if fixed {
            return None;
        }
        return Some((d0, s.get(1..).unwrap_or("")));
    }
    let d1 = i64::from(b.get(1).copied().unwrap_or(b'0') - b'0');
    Some((d0 * 10 + d1, s.get(2..).unwrap_or("")))
}

/// Go `atoi` (optional sign, then `leadingInt` that must consume everything).
fn atoi(s: &str) -> Option<i64> {
    let (neg, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..).unwrap_or("")),
        Some(b'+') => (false, s.get(1..).unwrap_or("")),
        _ => (false, s),
    };
    // leadingInt: digits; an empty run yields 0 with no error.
    let mut x: i64 = 0;
    for c in rest.bytes() {
        if !c.is_ascii_digit() {
            return None;
        }
        x = x.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
    }
    Some(if neg { -x } else { x })
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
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

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `time.Parse(time.RFC3339, value)`: the instant, or Go's error text (`Err(Some)`; the
/// `Option` is kept for callers written against the earlier API, it is never `None`).
pub fn parse_rfc3339(value: &str) -> Result<Instant, Option<String>> {
    if !value.is_ascii() {
        // Non-ASCII text never parses as RFC 3339; Go's general parser (time.Parse after the
        // RFC 3339 fast path fails) gives the error, with its \x quoting.
        return Err(Some(
            match tbls_expr::gotime::parse(RFC3339.as_bytes(), value.as_bytes()) {
                Err(e) => e,
                Ok(_) => format!("parsing time {}: extra text", tquote(value)),
            },
        ));
    }
    let v0 = value;
    let mut v = value;
    let skip = |v: &str, prefix: &str| -> Option<String> {
        if v.starts_with(prefix) {
            None
        } else {
            Some(parse_error(v0, prefix, v, ""))
        }
    };
    // 2006
    if v.len() < 4 || !is_digit(v.as_bytes(), 0) {
        return Err(Some(parse_error(v0, "2006", v, "")));
    }
    let year =
        atoi(v.get(..4).unwrap_or("")).ok_or_else(|| Some(parse_error(v0, "2006", v, "")))?;
    v = v.get(4..).unwrap_or("");
    // -01
    if let Some(e) = skip(v, "-") {
        return Err(Some(e));
    }
    v = v.get(1..).unwrap_or("");
    let hold = v;
    let (month, rest) = getnum(v, true).ok_or_else(|| Some(parse_error(v0, "01", hold, "")))?;
    v = rest;
    if !(1..=12).contains(&month) {
        return Err(Some(parse_error(v0, "01", v, ": month out of range")));
    }
    // -02
    if let Some(e) = skip(v, "-") {
        return Err(Some(e));
    }
    v = v.get(1..).unwrap_or("");
    let hold = v;
    let (day, rest) = getnum(v, true).ok_or_else(|| Some(parse_error(v0, "02", hold, "")))?;
    v = rest;
    // T15
    if let Some(e) = skip(v, "T") {
        return Err(Some(e));
    }
    v = v.get(1..).unwrap_or("");
    let hold = v;
    let (hour, rest) = getnum(v, false).ok_or_else(|| Some(parse_error(v0, "15", hold, "")))?;
    v = rest;
    if !(0..24).contains(&hour) {
        return Err(Some(parse_error(v0, "15", v, ": hour out of range")));
    }
    // :04
    if let Some(e) = skip(v, ":") {
        return Err(Some(e));
    }
    v = v.get(1..).unwrap_or("");
    let hold = v;
    let (min, rest) = getnum(v, true).ok_or_else(|| Some(parse_error(v0, "04", hold, "")))?;
    v = rest;
    if !(0..60).contains(&min) {
        return Err(Some(parse_error(v0, "04", v, ": minute out of range")));
    }
    // :05
    if let Some(e) = skip(v, ":") {
        return Err(Some(e));
    }
    v = v.get(1..).unwrap_or("");
    let hold = v;
    let (sec, rest) = getnum(v, true).ok_or_else(|| Some(parse_error(v0, "05", hold, "")))?;
    v = rest;
    if !(0..60).contains(&sec) {
        return Err(Some(parse_error(v0, "05", v, ": second out of range")));
    }
    // Fractional second not in the layout.
    let mut nsec: i64 = 0;
    let vb = v.as_bytes();
    if vb.len() >= 2 && matches!(vb.first(), Some(b'.') | Some(b',')) && is_digit(vb, 1) {
        let mut n = 2;
        while n < vb.len() && is_digit(vb, n) {
            n += 1;
        }
        // parseNanoseconds(value, n): digits after the separator, scaled to 9 places.
        let digits = v.get(1..n).unwrap_or("");
        let mut ns: i64 = 0;
        for (i, c) in digits.bytes().enumerate() {
            if i >= 9 {
                break;
            }
            ns = ns * 10 + i64::from(c - b'0');
        }
        let used = digits.len().min(9);
        for _ in used..9 {
            ns *= 10;
        }
        nsec = ns;
        v = v.get(n..).unwrap_or("");
    }
    // Z07:00
    let offset_secs: i64;
    if v.as_bytes().first() == Some(&b'Z') {
        v = v.get(1..).unwrap_or("");
        offset_secs = 0;
    } else {
        let hold = v;
        let vb = v.as_bytes();
        if vb.len() < 6 || vb.get(3) != Some(&b':') {
            return Err(Some(parse_error(v0, "Z07:00", hold, "")));
        }
        let sign = vb.first().copied().unwrap_or(b' ');
        let hh = v.get(1..3).unwrap_or("");
        let mm = v.get(4..6).unwrap_or("");
        v = v.get(6..).unwrap_or("");
        let h = getnum(hh, true);
        let m = if h.is_some() { getnum(mm, true) } else { None };
        let bad = h.is_none() || m.is_none();
        let hr = h.map(|x| x.0).unwrap_or(0);
        let mn = m.map(|x| x.0).unwrap_or(0);
        if hr > 24 {
            return Err(Some(parse_error(
                v0,
                "Z07:00",
                v,
                ": time zone offset hour out of range",
            )));
        }
        if mn > 60 {
            return Err(Some(parse_error(
                v0,
                "Z07:00",
                v,
                ": time zone offset minute out of range",
            )));
        }
        let off = (hr * 60 + mn) * 60;
        offset_secs = match sign {
            b'+' if !bad => off,
            b'-' if !bad => -off,
            _ => return Err(Some(parse_error(v0, "Z07:00", hold, ""))),
        };
    }
    if !v.is_empty() {
        return Err(Some(format!(
            "parsing time {}: extra text: {}",
            tquote(v0),
            tquote(v)
        )));
    }
    if day < 1 || day > days_in(month, year) {
        return Err(Some(parse_error(v0, "", v, ": day out of range")));
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs;
    Ok(Instant(i128::from(secs) * SECOND + i128::from(nsec)))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Ok(Instant(0)));
        assert_eq!(
            parse_rfc3339("2099-01-01T00:00:00Z").map(|i| i.unix()),
            Ok(4_070_908_800)
        );
        assert_eq!(
            parse_rfc3339("1970-01-01T01:00:00.5+01:00"),
            Ok(Instant(SECOND / 2))
        );
        assert_eq!(
            parse_rfc3339(""),
            Err(Some(
                "parsing time \"\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"\" as \"2006\""
                    .into()
            ))
        );
        assert_eq!(
            parse_rfc3339("2020-02-30T00:00:00Z"),
            Err(Some(
                "parsing time \"2020-02-30T00:00:00Z\": day out of range".into()
            ))
        );
        assert_eq!(
            parse_rfc3339("2020-13-01T00:00:00Z"),
            Err(Some(
                "parsing time \"2020-13-01T00:00:00Z\": month out of range".into()
            ))
        );
    }
}
