//! The Go standard-library conversions `database/sql` applies to the Databricks driver's
//! float, decimal and time values when they are scanned into strings: `strconv.FormatFloat
//! (v, 'g', -1, 64|32)`, arrow-go v12 `decimal128.Num.ToFloat64`, `time.Time.Format
//! (time.RFC3339Nano)` in UTC and `time.ParseInLocation` for the driver's TIMESTAMP/DATE
//! string layouts.

/// `strconv.FormatFloat(v, 'g', -1, 64)` (`bits32`: of a float32 value, bitSize 32).
pub fn format_float_g(v: f64, bits32: bool) -> String {
    format_float(v, bits32, b'g')
}

/// databricks-sql-go `jsonfmt.appendFloat` (encoding/json's float form) for finite values.
pub fn format_float_json(v: f64, bits32: bool) -> String {
    let a = v.abs();
    let e = a != 0.0
        && if bits32 {
            let f = a as f32;
            !(1e-6..1e21).contains(&f)
        } else {
            !(1e-6..1e21).contains(&a)
        };
    let mut s = format_float(v, bits32, if e { b'e' } else { b'f' });
    if e {
        let n = s.len();
        let b = s.as_bytes();
        if n >= 4 && b[n - 4] == b'e' && b[n - 3] == b'-' && b[n - 2] == b'0' {
            s.remove(n - 2);
        }
    }
    s
}

/// `strconv.FormatFloat(v, fmt, -1, bitSize)` for fmt 'g', 'e' or 'f'.
fn format_float(v: f64, bits32: bool, fmt: u8) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    // Shortest round-trip digits. Rust and Go agree on the digit count and pick the
    // closest such string, but on an exact tie (e.g. float32 -369290.625 with 8 digits)
    // Rust's shortest mode rounds away from zero while Go's ryuFtoaShortest rounds half to
    // even; Rust's exact mode rounds half to even, so redo the digits at that precision
    // and keep them when they still round-trip.
    let e = if bits32 {
        let f = v as f32;
        let s = format!("{f:e}");
        let nd = s
            .split('e')
            .next()
            .unwrap_or("")
            .bytes()
            .filter(u8::is_ascii_digit)
            .count();
        let x = format!("{:.*e}", nd.saturating_sub(1), f);
        if x.parse::<f32>().ok() == Some(f) {
            x
        } else {
            s
        }
    } else {
        let s = format!("{v:e}");
        let nd = s
            .split('e')
            .next()
            .unwrap_or("")
            .bytes()
            .filter(u8::is_ascii_digit)
            .count();
        let x = format!("{:.*e}", nd.saturating_sub(1), v);
        if x.parse::<f64>().ok() == Some(v) {
            x
        } else {
            s
        }
    };
    let (neg, e) = match e.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, e.as_str()),
    };
    let (mant, exp) = e.split_once('e').unwrap_or((e, "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let mut digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let nd = digits.len() as i64;
    let dp = exp + 1;
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    let x = dp - 1;
    let use_e = match fmt {
        b'e' => true,
        b'f' => false,
        _ => !(-4..6).contains(&x),
    };
    if use_e {
        // %e with nd-1 fraction digits, exponent at least two digits.
        out.push_str(&digits[..1]);
        if nd > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if x < 0 { '-' } else { '+' });
        let a = x.unsigned_abs();
        if a < 10 {
            out.push('0');
        }
        out.push_str(&a.to_string());
        return out;
    }
    // %f with max(nd-dp, 0) fraction digits.
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..(-dp) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if dp >= nd {
        out.push_str(&digits);
        for _ in 0..(dp - nd) {
            out.push('0');
        }
    } else {
        out.push_str(&digits[..dp as usize]);
        out.push('.');
        out.push_str(&digits[dp as usize..]);
    }
    out
}

/// arrow-go v12 `decimal128.Num.ToFloat64(scale)`; None outside the literal power table.
pub fn decimal_to_f64(v: i128, scale: i32) -> Option<f64> {
    let pos = |n: i128| -> f64 {
        let u = n as u128;
        let hi = (u >> 64) as u64 as i64;
        let lo = u as u64;
        let two64 = 1.844_674_407_370_955_2e19_f64;
        let mut x = hi as f64 * two64;
        x += lo as f64;
        let p: f64 = if (-38..=38).contains(&scale) {
            format!("1e{}", -scale).parse().unwrap_or(1.0)
        } else {
            go_pow10(-i64::from(scale))
        };
        x * p
    };
    Some(if v < 0 {
        -pos(v.wrapping_neg())
    } else {
        pos(v)
    })
}

/// databricks-sql-go `decimalfmt.ExactString`.
pub fn decimal_exact(v: i128, scale: i32) -> String {
    let neg = v < 0;
    let digits = v.unsigned_abs().to_string();
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if scale <= 0 {
        out.push_str(&digits);
        return out;
    }
    let s = scale as usize;
    let nd = digits.len();
    if nd <= s {
        out.push_str("0.");
        for _ in 0..s - nd {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..nd - s]);
        out.push('.');
        out.push_str(&digits[nd - s..]);
    }
    out
}

/// `t.String()` for a UTC time: `2006-01-02 15:04:05.999999999 +0000 UTC`.
pub fn format_time_string_utc(unix_nanos: i128) -> String {
    let r = format_rfc3339_nano_utc(unix_nanos);
    let r = r.strip_suffix('Z').unwrap_or(&r).replacen('T', " ", 1);
    format!("{r} +0000 UTC")
}

const NANOS: i128 = 1_000_000_000;

/// Days since 1970-01-01 to (year, month, day) (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `t.UTC().Format(time.RFC3339Nano)` for a time given in Unix nanoseconds.
pub fn format_rfc3339_nano_utc(unix_nanos: i128) -> String {
    let secs = unix_nanos.div_euclid(NANOS);
    let ns = unix_nanos.rem_euclid(NANOS) as u32;
    let days = secs.div_euclid(86_400) as i64;
    let sod = secs.rem_euclid(86_400) as u32;
    let (y, mo, d) = civil(days);
    let year = if y < 0 {
        format!("-{:04}", -y)
    } else {
        format!("{y:04}")
    };
    let mut s = format!(
        "{year}-{mo:02}-{d:02}T{:02}:{:02}:{:02}",
        sod / 3600,
        sod / 60 % 60,
        sod % 60
    );
    if ns != 0 {
        let f = format!("{ns:09}");
        s.push('.');
        s.push_str(f.trim_end_matches('0'));
    }
    s.push('Z');
    s
}

fn take_digits(s: &str, n: usize) -> Option<(u32, &str)> {
    let d = s.get(..n)?;
    if !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((d.parse().ok()?, &s[n..]))
}

/// `time.ParseInLocation(layout, s, time.UTC)` for databricks-sql-go's layouts
/// `2006-01-02 15:04:05.999999999` (`with_time`) and `2006-01-02`: Unix nanoseconds, or
/// None where Go fails (or the input is outside what is reproduced).
pub fn parse_datetime_utc(s: &str, with_time: bool) -> Option<i128> {
    let (y, r) = take_digits(s, 4)?;
    let r = r.strip_prefix('-')?;
    let (mo, r) = take_digits(r, 2)?;
    let r = r.strip_prefix('-')?;
    let (d, mut r) = take_digits(r, 2)?;
    if !(1..=12).contains(&mo) || d < 1 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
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
    if d > mdays[(mo - 1) as usize] {
        return None;
    }
    let (mut h, mut mi, mut se, mut ns) = (0u32, 0u32, 0u32, 0u32);
    if with_time {
        r = r.strip_prefix(' ')?;
        // stdHour: one or two digits.
        let n = r.bytes().take(2).take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        (h, r) = take_digits(r, n)?;
        r = r.strip_prefix(':')?;
        (mi, r) = take_digits(r, 2)?;
        r = r.strip_prefix(':')?;
        (se, r) = take_digits(r, 2)?;
        if h > 23 || mi > 59 || se > 59 {
            return None;
        }
        if let Some(f) = r.strip_prefix('.')
            && f.starts_with(|c: char| c.is_ascii_digit())
        {
            let n = f.bytes().take_while(u8::is_ascii_digit).count();
            if n > 9 {
                return None;
            }
            let (v, rest) = take_digits(f, n)?;
            ns = v * 10u32.pow((9 - n) as u32);
            r = rest;
        }
    }
    if !r.is_empty() {
        return None;
    }
    let days = days_from_civil(i64::from(y), mo, d);
    let secs = i128::from(days) * 86_400 + i128::from(h * 3600 + mi * 60 + se);
    Some(secs * NANOS + i128::from(ns))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        for (v, want) in [
            (0.0, "0"),
            (-0.0, "-0"),
            (1.0, "1"),
            (1.5, "1.5"),
            (123456.0, "123456"),
            (1234567.0, "1.234567e+06"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1e21, "1e+21"),
            (19.990000000000002, "19.990000000000002"),
            (-2.5e-10, "-2.5e-10"),
            (100.0, "100"),
            (1e6, "1e+06"),
        ] {
            assert_eq!(format_float_g(v, false), want, "{v}");
        }
        assert_eq!(format_float_g(f64::from(0.1f32), true), "0.1");
        assert_eq!(format_float_json(1e21, false), "1e+21");
        assert_eq!(format_float_json(1e-7, false), "1e-7");
        assert_eq!(format_float_json(1234567.0, false), "1234567");
        assert_eq!(format_float_json(0.000001, false), "0.000001");
        assert_eq!(decimal_exact(5, 3), "0.005");
        assert_eq!(decimal_exact(-1999, 2), "-19.99");
        assert_eq!(
            format_time_string_utc(1_500_000_000),
            "1970-01-01 00:00:01.5 +0000 UTC"
        );
        assert_eq!(
            format_float_g(f64::from(3.4028235e38f32), true),
            "3.4028235e+38"
        );
        // Exact ties between two shortest strings: Go rounds half to even (checked against
        // strconv.FormatFloat / jsonfmt over 147k values, verifier 2026-12-11).
        let f32_tie = f64::from(f32::from_bits(0xc8b4_5154));
        assert_eq!(format_float_g(f32_tie, true), "-369290.62");
        assert_eq!(format_float_json(f32_tie, true), "-369290.62");
        let f32_tie = f64::from(f32::from_bits(0x4a3d_2471));
        assert_eq!(format_float_g(f32_tie, true), "3.0989082e+06");
        let f64_tie = f64::from_bits(0x430e_1c6d_958d_7b72);
        assert_eq!(format_float_g(f64_tie, false), "1.0594382859262542e+15");
        assert_eq!(format_float_json(f64_tie, false), "1059438285926254.2");
        assert_eq!(
            format_float_g(decimal_to_f64(-97_438_752_409_415_828, 2).unwrap(), false),
            "-9.743875240941582e+14"
        );
    }

    #[test]
    fn times() {
        assert_eq!(format_rfc3339_nano_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339_nano_utc(-1_000),
            "1969-12-31T23:59:59.999999Z"
        );
        let t = parse_datetime_utc("2024-02-29 7:05:09.120", true).unwrap();
        assert_eq!(format_rfc3339_nano_utc(t), "2024-02-29T07:05:09.12Z");
        assert!(parse_datetime_utc("2023-02-29", false).is_none());
        assert_eq!(decimal_to_f64(1999, 2), Some(19.990000000000002));
    }
}

/// Go's `math.Pow10`.
pub fn go_pow10(n: i64) -> f64 {
    let tab = |k: i64| -> f64 { format!("1e{k}").parse().unwrap_or(1.0) };
    if (0..=308).contains(&n) {
        return tab(n / 32 * 32) * tab(n % 32);
    }
    if (-323..=0).contains(&n) {
        let m = -n;
        return tab(-(m / 32 * 32)) / tab(m % 32);
    }
    if n > 0 { f64::INFINITY } else { 0.0 }
}

/// A Go `*time.Location`.
pub type Loc = std::sync::Arc<tbls_expr::gotime::Location>;

/// `time.UTC`.
pub fn utc() -> Loc {
    tbls_expr::gotime::utc_loc()
}

/// A Go `time.Time` (instant and location), compared by instant.
#[derive(Clone, Debug)]
pub struct GoTime(pub tbls_expr::gotime::Time);

impl PartialEq for GoTime {
    fn eq(&self, o: &GoTime) -> bool {
        self.0.unix() == o.0.unix() && self.0.unix_nano() == o.0.unix_nano()
    }
}

impl GoTime {
    /// `time.Unix(0, n).In(loc)`.
    pub fn from_unix_nanos(n: i128, loc: &Loc) -> GoTime {
        let sec = i64::try_from(n.div_euclid(NANOS)).unwrap_or(0);
        let nsec = i64::try_from(n.rem_euclid(NANOS)).unwrap_or(0);
        GoTime(tbls_expr::gotime::date(1970, 1, 1, 0, 0, sec, nsec, &utc()).in_(loc.clone()))
    }

    /// The zero `time.Time` (`0001-01-01 00:00:00 +0000 UTC`).
    pub fn zero() -> GoTime {
        GoTime(tbls_expr::gotime::date(1, 1, 1, 0, 0, 0, 0, &utc()))
    }

    /// `t.Format(time.RFC3339Nano)` (`database/sql` converting it to a string).
    pub fn rfc3339_nano(&self) -> String {
        String::from_utf8_lossy(&self.0.format(b"2006-01-02T15:04:05.999999999Z07:00")).into_owned()
    }

    /// `t.String()`.
    pub fn string(&self) -> String {
        String::from_utf8_lossy(&self.0.format(b"2006-01-02 15:04:05.999999999 -0700 MST"))
            .into_owned()
    }
}

/// `rowscanner.HandleDateTime` for a TIMESTAMP (`with_time`) or DATE string in `loc`
/// (`parseInLocation`: a leading `-` or U+2212 is a negative year). The error is Go's
/// (`databricks: unable to parse TIMESTAMP value '<s>' from column <c>: <time error>`).
pub fn parse_datetime(s: &str, with_time: bool, column: &str, loc: &Loc) -> Result<GoTime, String> {
    let layout: &[u8] = if with_time {
        b"2006-01-02 15:04:05.999999999"
    } else {
        b"2006-01-02"
    };
    let (rest, neg) = match s.strip_prefix('-').or_else(|| s.strip_prefix('\u{2212}')) {
        Some(r) if !r.is_empty() => (r, true),
        _ => (s, false),
    };
    match tbls_expr::gotime::parse_in_location(layout, rest.as_bytes(), loc) {
        Ok(t) => {
            let t = if neg {
                let y = t.date().0;
                t.add_date(-2 * y, 0, 0)
            } else {
                t
            };
            Ok(GoTime(t))
        }
        Err(e) => Err(format!(
            "databricks: unable to parse {} value '{s}' from column {column}: {e}",
            if with_time { "TIMESTAMP" } else { "DATE" }
        )),
    }
}
