//! `github.com/k1LoW/duration` v1.2.0 `Parse`, as tbls uses it for
//! `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME`, and the `time.Duration` arithmetic and
//! formatting `google.golang.org/api/impersonate` applies to the result.

const NS: f64 = 1.0;
const US: f64 = 1e3;
const MS: f64 = 1e6;
const S: f64 = 1e9;
const MIN: f64 = 60e9;
const H: f64 = 3600e9;
const D: f64 = 86400e9;
const W: f64 = 604800e9;

fn unit(u: &str) -> Option<f64> {
    Some(match u {
        "ns" | "nsec" | "nanosecond" | "nanoseconds" => NS,
        "us" | "usec" | "microsecond" | "microseconds" => US,
        "ms" | "msec" | "millisecond" | "milliseconds" => MS,
        "s" | "sec" | "second" | "seconds" => S,
        "m" | "min" | "minute" | "minutes" => MIN,
        "h" | "hour" | "hours" => H,
        "d" | "day" | "days" => D,
        "w" | "week" | "weeks" => W,
        _ => return None,
    })
}

/// `strconv.ParseFloat(s, 64)` for strings of ASCII digits and dots only.
fn parse_float(s: &str) -> Result<f64, String> {
    let q = format!("\"{s}\"");
    let digits = s.bytes().filter(|b| b.is_ascii_digit()).count();
    let dots = s.bytes().filter(|&b| b == b'.').count();
    if digits == 0 || dots > 1 {
        return Err(format!("strconv.ParseFloat: parsing {q}: invalid syntax"));
    }
    match s.parse::<f64>() {
        Ok(f) if f.is_infinite() => Err(format!(
            "strconv.ParseFloat: parsing {q}: value out of range"
        )),
        Ok(f) => Ok(f),
        Err(_) => Err(format!("strconv.ParseFloat: parsing {q}: invalid syntax")),
    }
}

/// Go's float64 -> int64 conversion on amd64 (CVTTSD2SQ: out of range and NaN give
/// 0x8000000000000000).
fn f64_to_i64(f: f64) -> i64 {
    if f.is_nan() || !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) {
        i64::MIN
    } else {
        f as i64
    }
}

fn build(negative: bool, value: &str, unit_s: &str) -> Result<i64, String> {
    let v = parse_float(value)?;
    let u = unit(unit_s).ok_or_else(|| "invalid unit".to_string())?;
    let n = if negative { -1.0 } else { 1.0 };
    Ok(f64_to_i64(n * v * u))
}

/// Go `unicode.ToLower` of the runes that can matter (ASCII, and the two non-ASCII runes
/// whose simple lower-case mapping is ASCII); other runes stay non-ASCII either way.
fn go_lower(c: char) -> char {
    match c {
        'A'..='Z' => c.to_ascii_lowercase(),
        '\u{0130}' => 'i',
        '\u{212A}' => 'k',
        _ => c,
    }
}

/// `duration.Parse(s)`: nanoseconds, or Go's error text.
pub fn parse(s: &str) -> Result<i64, String> {
    let s: String = s.chars().map(go_lower).collect();
    let mut duration: i64 = 0;
    let mut value = String::new();
    let mut unit_s = String::new();
    let mut negative = false;
    for token in s.chars() {
        match token {
            '+' | '-' => {
                if !unit_s.is_empty() {
                    let d = build(negative, &value, &unit_s)?;
                    duration = duration.wrapping_add(d);
                    value.clear();
                    unit_s.clear();
                }
                negative = token == '-';
            }
            '0'..='9' | '.' => {
                if !unit_s.is_empty() {
                    let d = build(negative, &value, &unit_s)?;
                    duration = duration.wrapping_add(d);
                    value.clear();
                    unit_s.clear();
                }
                value.push(token);
            }
            ' ' => {}
            _ => unit_s.push(token),
        }
    }
    let d = build(negative, &value, &unit_s)?;
    Ok(duration.wrapping_add(d))
}

/// `time.Duration.Hours()`.
pub fn hours(d: i64) -> f64 {
    let hour: i64 = 3_600_000_000_000;
    let h = d / hour;
    let nsec = d % hour;
    h as f64 + nsec as f64 / (60.0 * 60.0 * 1e9)
}

/// `time.Duration.Seconds()`.
pub fn seconds(d: i64) -> f64 {
    let sec = d / 1_000_000_000;
    let nsec = d % 1_000_000_000;
    sec as f64 + nsec as f64 / 1e9
}

/// `fmt.Sprintf("%.f", f)` (round half to even on the exact binary value, like Go).
pub fn format_f0(f: f64) -> String {
    format!("{f:.0}")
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
    fn parses() {
        assert_eq!(parse("300sec"), Ok(300_000_000_000));
        assert_eq!(parse("1h30m"), Ok(5_400_000_000_000));
        assert_eq!(parse("1.5 Hours"), Ok(5_400_000_000_000));
        assert_eq!(parse("-5s"), Ok(-5_000_000_000));
        assert_eq!(parse("5"), Err("invalid unit".into()));
        assert_eq!(
            parse("sec"),
            Err("strconv.ParseFloat: parsing \"\": invalid syntax".into())
        );
        assert_eq!(
            parse("1.2.3s"),
            Err("strconv.ParseFloat: parsing \"1.2.3\": invalid syntax".into())
        );
        assert_eq!(format_f0(2.5), "2");
        assert_eq!(format_f0(3.5), "4");
        assert_eq!(format_f0(-0.4), "-0");
        assert_eq!(format_f0(300.0), "300");
    }
}
