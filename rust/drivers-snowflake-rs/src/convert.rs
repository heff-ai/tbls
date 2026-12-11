//! gosnowflake `stringToValue` (`converter.go`) for JSON results, followed by
//! `database/sql`'s `convertAssign` into the `*string` / `*sql.NullString` tbls scans into:
//! the Go value each Snowflake type becomes, printed as Go prints it (`time.Time` as
//! `RFC3339Nano`, `[]byte` as its bytes). Errors are Go's texts (`strconv.ParseInt`,
//! `encoding/hex`, gosnowflake's `TIMESTAMP_TZ` errors).

use crate::errors::{Result, SnowflakeError, go, unsupported};

const ERR_INVALID_TIMESTAMP_TZ: i64 = 268000;
const ERR_INVALID_BINARY_HEX_FORM: i64 = 268002;
const SQL_STATE_INVALID_DATA_TIME_FORMAT: &str = "22007";
const SQL_STATE_NUMERIC_VALUE_OUT_OF_RANGE: &str = "22003";

/// What a column of a JSON result needs for the conversion.
#[derive(Debug, Clone, Default)]
pub struct ColumnMeta {
    pub r#type: String,
    /// `len(fields)` of the row type (structured types).
    pub fields: usize,
    /// The row type's `scale` (Arrow results).
    pub scale: i64,
}

/// The session's `TIMEZONE` (for `timestamp_ltz`): `None` when the session has none (Go:
/// `time.Local`).
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub timezone: Option<String>,
}

fn quote(s: &str) -> Result<String> {
    gojsonc::quote::quote(s)
        .ok_or_else(|| unsupported("strconv.Quote of a rune Go's tables decide"))
}

/// `strconv.ParseInt(s, 10, 64)`.
fn parse_int(s: &str) -> Result<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let syntax = || -> Result<i64> {
        Err(go(format!(
            "strconv.ParseInt: parsing {}: invalid syntax",
            quote(s)?
        )))
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        // Go 1.27 also accepts underscores only with base 0.
        return syntax();
    }
    match s.parse::<i64>() {
        Ok(v) => Ok(v),
        Err(_) => Err(go(format!(
            "strconv.ParseInt: parsing {}: value out of range",
            quote(s)?
        ))),
    }
}

/// `extractTimestamp`: (sec, nsec), with its debug lines.
fn extract_timestamp(s: &str) -> Result<(i64, i64)> {
    // `logger.Debugf("SRC: %v", srcValue)` prints the *string's address (fixed here).
    crate::log::convert_debug("converter.go:932", || {
        format!("SRC: {}", crate::gofmt::POINTER)
    });
    let r = extract_timestamp_inner(s)?;
    crate::log::convert_debug("converter.go:959", || {
        format!("sec: {}, nsec: {}", r.0, r.1)
    });
    Ok(r)
}

fn extract_timestamp_inner(s: &str) -> Result<(i64, i64)> {
    match s.find('.') {
        None => Ok((parse_int(s)?, 0)),
        Some(i) => {
            let sec = parse_int(&s[..i])?;
            let frac = &s[i + 1..];
            if frac.len() > 9 {
                return Err(unsupported(
                    "a fraction of more than 9 digits (gosnowflake panics in strings.Repeat)",
                ));
            }
            let nsec = parse_int(&format!("{frac}{}", "0".repeat(9 - frac.len())))?;
            Ok((sec, nsec))
        }
    }
}

/// Days since 1970-01-01 to (year, month, day) (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `time.Time.Format(time.RFC3339Nano)` of the instant `sec`+`nsec` (Unix) shown at
/// `offset` seconds east of UTC.
pub fn rfc3339_nano(sec: i64, nsec: i64, offset: i64) -> Result<String> {
    // time.Unix(sec, nsec) normalizes nsec into [0, 1e9).
    let local = sec
        .checked_add(nsec.div_euclid(1_000_000_000))
        .and_then(|s| s.checked_add(offset))
        .ok_or_else(|| unsupported("a time outside int64 seconds"))?;
    let ns = nsec.rem_euclid(1_000_000_000);
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (y, mo, d) = civil(days);
    if !(0..=9999).contains(&y) {
        return Err(unsupported("a year outside 0..9999 (Go's year formatting)"));
    }
    let mut out = format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    );
    if ns != 0 {
        let f = format!("{ns:09}");
        out.push('.');
        out.push_str(f.trim_end_matches('0'));
    }
    if offset == 0 {
        out.push('Z');
    } else {
        let a = offset.abs();
        out.push(if offset < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}:{:02}", a / 3600, a / 60 % 60));
    }
    Ok(out)
}

/// `hex.DecodeString` with Go's errors.
fn hex_decode(s: &str) -> std::result::Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let invalid = |c: u8| -> String {
        // %#U of rune(c): "U+0067 'g'", without the quoted rune when not printable.
        let r = char::from(c);
        let printable = gojsonc::quote::is_print(r).unwrap_or(false);
        if printable {
            format!("encoding/hex: invalid byte: U+{:04X} '{r}'", u32::from(c))
        } else {
            format!("encoding/hex: invalid byte: U+{:04X}", u32::from(c))
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut j = 1;
    while j < b.len() {
        let (p, q) = (b[j - 1], b[j]);
        let Some(a) = val(p) else {
            return Err(invalid(p));
        };
        let Some(c) = val(q) else {
            return Err(invalid(q));
        };
        out.push((a << 4) | c);
        j += 2;
    }
    if b.len() % 2 == 1 {
        let last = b[j - 1];
        if val(last).is_none() {
            return Err(invalid(last));
        }
        return Err("encoding/hex: odd length hex string".to_string());
    }
    Ok(out)
}

/// The offset of the session's `TIMEZONE` at `unix` (`getCurrentLocation`:
/// `time.LoadLocation`, else `time.Local`).
fn ltz_offset(session: &Session, unix: i64) -> Result<i64> {
    let Some(name) = session.timezone.as_deref() else {
        return Ok(crate::tz::local_offset(unix));
    };
    if name.is_empty() || name == "UTC" {
        return Ok(0);
    }
    if name == "Local" {
        return Ok(crate::tz::local_offset(unix));
    }
    // LoadLocation rejects these names (then Local is used).
    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Ok(crate::tz::local_offset(unix));
    }
    if std::env::var_os("ZONEINFO").is_some() {
        return Err(unsupported(
            "ZONEINFO (time.LoadLocation's zip/directory source)",
        ));
    }
    for dir in [
        "/usr/share/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
        "/usr/lib/locale/TZ/",
        "/etc/zoneinfo/",
    ] {
        if let Ok(data) = std::fs::read(format!("{dir}{name}")) {
            return crate::tz::parse_tzif(&data, unix)
                .ok_or_else(|| unsupported("a zoneinfo file Go may read differently"));
        }
    }
    Err(unsupported(
        "a TIMEZONE missing from the system zoneinfo (Go falls back to its embedded tzdata)",
    ))
}

/// `stringToValue` + `convertAssign` to a string, for one non-NULL cell.
pub fn json_cell(meta: &ColumnMeta, value: &str, session: &Session) -> Result<String> {
    crate::log::convert_debug("converter.go:983", || {
        // Values over 1024 bytes are cut (Go slices the bytes) for the log line.
        let shown = if value.len() > 1024 {
            let b = &value.as_bytes()[..1024];
            format!(
                "{}... ({} bytes total)",
                schema_rs::gostr::from_go_bytes(b),
                value.len()
            )
        } else {
            value.to_string()
        };
        format!("snowflake data type: {}, raw value: {shown}", meta.r#type)
    });
    match meta.r#type.as_str() {
        "date" => {
            let v = parse_int(value)?;
            let sec = v
                .checked_mul(86_400)
                .ok_or_else(|| unsupported("a date overflowing int64 seconds"))?;
            rfc3339_nano(sec, 0, 0)
        }
        "time" => {
            let (sec, nsec) = extract_timestamp(value)?;
            // time.Time{}.Add(Duration(sec*1e9 + nsec)): from 0001-01-01 UTC.
            let d = sec
                .checked_mul(1_000_000_000)
                .and_then(|s| s.checked_add(nsec))
                .ok_or_else(|| unsupported("a TIME overflowing time.Duration"))?;
            const YEAR1: i64 = -62_135_596_800;
            if d < 0 {
                return Err(unsupported("a negative TIME (before year 1)"));
            }
            rfc3339_nano(
                YEAR1 + d.div_euclid(1_000_000_000),
                d.rem_euclid(1_000_000_000),
                0,
            )
        }
        "timestamp_ntz" => {
            let (sec, nsec) = extract_timestamp(value)?;
            rfc3339_nano(sec, nsec, 0)
        }
        "timestamp_ltz" => {
            let (sec, nsec) = extract_timestamp(value)?;
            let unix = sec + nsec.div_euclid(1_000_000_000);
            rfc3339_nano(sec, nsec, ltz_offset(session, unix)?)
        }
        "timestamp_tz" => {
            crate::log::convert_debug("converter.go:1076", || format!("tz: {value}"));
            let parts: Vec<&str> = value.split(' ').collect();
            if parts.len() != 2 {
                return Err(SnowflakeError::with_state(
                    ERR_INVALID_TIMESTAMP_TZ,
                    SQL_STATE_INVALID_DATA_TIME_FORMAT,
                    format!(
                        "invalid TIMESTAMP_TZ data. The value doesn't consist of two numeric values separated by a space: {value}"
                    ),
                )
                .into());
            }
            let (sec, nsec) = extract_timestamp(parts[0])?;
            let Ok(off) = parse_int(parts[1]) else {
                return Err(SnowflakeError::with_state(
                    ERR_INVALID_TIMESTAMP_TZ,
                    SQL_STATE_INVALID_DATA_TIME_FORMAT,
                    format!(
                        "invalid TIMESTAMP_TZ data. The offset value is not integer: {}",
                        parts[1]
                    ),
                )
                .into());
            };
            // Location(int(offset) - 1440): a fixed zone of that many minutes.
            let minutes = off - 1440;
            if minutes.abs() > 100_000 {
                return Err(unsupported(
                    "a TIMESTAMP_TZ offset beyond Go's int conversion",
                ));
            }
            rfc3339_nano(sec, nsec, minutes * 60)
        }
        "binary" => match hex_decode(value) {
            Ok(b) => String::from_utf8(b)
                .map_err(|_| unsupported("BINARY bytes that are not UTF-8 (a Go string of them)")),
            Err(m) => Err(SnowflakeError::with_state(
                ERR_INVALID_BINARY_HEX_FORM,
                SQL_STATE_NUMERIC_VALUE_OUT_OF_RANGE,
                m,
            )
            .into()),
        },
        "map" if meta.fields < 2 => Err(unsupported(
            "a MAP column without key and value metadata (gosnowflake panics)",
        )),
        // text, real, variant, fixed, decfloat, boolean, object/array/map without
        // structured types (tbls never enables them), and unknown types: the string.
        _ => Ok(value.to_string()),
    }
}

/// `decimal128.Num.ToString(scale)` for `0 <= scale <= 38`: the exact decimal (arrow-go
/// divides by `10^scale` at 128-bit precision and prints `scale` decimals, which lands on
/// the exact value for every 128-bit integer but -2^127).
fn decimal_string(v: i128, scale: i64) -> Result<String> {
    if !(0..=38).contains(&scale) || v == i128::MIN {
        return Err(unsupported(
            "a decimal scale outside 0..38 (arrow-go panics or rounds)",
        ));
    }
    let digits = v.unsigned_abs().to_string();
    let s = scale as usize;
    let mut out = String::new();
    if v < 0 {
        out.push('-');
    }
    if s == 0 {
        out.push_str(&digits);
        return Ok(out);
    }
    let padded = if digits.len() <= s {
        format!("{}{digits}", "0".repeat(s + 1 - digits.len()))
    } else {
        digits
    };
    let (i, f) = padded.split_at(padded.len() - s);
    out.push_str(i);
    out.push('.');
    out.push_str(f);
    Ok(out)
}

/// gosnowflake's `arrowIntToValue` (higher precision off) as a string.
fn arrow_int(meta: &ColumnMeta, v: i64) -> Result<String> {
    if meta.scale == 0 {
        Ok(v.to_string())
    } else {
        decimal_string(i128::from(v), meta.scale)
    }
}

/// `math.Pow10(n)` converted to int64 for `0 <= n <= 18`, and 0 for negative `n`
/// (`extractEpoch`, `extractFraction`, `arrowTimeToValue`).
fn pow10(n: i64) -> i64 {
    if n < 0 { 0 } else { 10i64.pow(n as u32) }
}

/// `arrowSnowflakeTimestampToTime`: the (sec, nsec) of an `int64` value at `scale`.
fn split_scaled(value: i64, scale: i64) -> (i64, i64) {
    let p = pow10(scale);
    (value / p, (value % p).wrapping_mul(pow10(9 - scale)))
}

fn go_string(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec())
        .map_err(|_| unsupported("Arrow bytes that are not UTF-8 (a Go string of them)"))
}

/// gosnowflake `arrowToValue` (higher precision, structured types and DECFLOAT mapping
/// off, as tbls runs it) followed by `convertAssign` to a string, for row `row` of `col`.
/// A type gosnowflake asserts and would panic on, and its conversion errors, decline.
pub fn arrow_cell(
    meta: &ColumnMeta,
    col: &crate::arrow::Column,
    row: usize,
    session: &Session,
) -> Result<Option<String>> {
    use crate::arrow::Column as C;
    let panic = || -> Result<Option<String>> {
        Err(unsupported(format!(
            "a {} column sent as Arrow {:?} (gosnowflake panics)",
            meta.r#type,
            col.arrow_type()
        )))
    };
    // arrowToValue's errors: Go's text (the caller adds its context).
    let error = |text: &str| -> Result<Option<String>> { Err(go(text)) };
    if !meta.r#type.is_ascii() {
        return Err(unsupported("strings.ToUpper of a non-ASCII column type"));
    }
    let null = col.is_null(row);
    let scale = meta.scale;
    // types.GetSnowflakeType: an unknown name maps to FIXED (the zero value).
    match meta.r#type.to_ascii_uppercase().as_str() {
        "REAL" => match col {
            C::Float64(v) => Ok(v[row].map(crate::gojson::format_float_g)),
            _ => panic(),
        },
        "DECFLOAT" => {
            let C::Struct(_, fields) = col else {
                return panic();
            };
            if null {
                return Ok(None);
            }
            let (Some(C::Int(16, exp)), Some(C::Binary(mant))) = (fields.first(), fields.get(1))
            else {
                return panic();
            };
            let (Some(exponent), Some(b)) = (exp[row], mant[row].as_ref()) else {
                return Err(unsupported("a DECFLOAT with a null field"));
            };
            if b.is_empty() {
                return panic();
            }
            if b.len() > 16 {
                let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
                return error(&format!(
                    "failed to parse mantissa bytes: {hex}, error: input byte slice is too long (max 16 bytes)"
                ));
            }
            // parseTwosComplementBigEndian
            let mut m: i128 = if b[0] & 0x80 != 0 { -1 } else { 0 };
            for &x in b {
                m = (m << 8) | i128::from(x);
            }
            let ms = m.to_string();
            if ms == "0" {
                return Ok(Some("0".into()));
            }
            let negative = m < 0;
            let mut unsigned = ms.trim_start_matches('-').to_string();
            let len = unsigned.len();
            if len > 1 {
                unsigned = format!("{}.{}", &unsigned[..1], &unsigned[1..]);
            }
            let mantissa = if negative {
                format!("-{unsigned}")
            } else {
                unsigned
            };
            let e = (exponent as i16).wrapping_add(len as i16).wrapping_sub(1);
            Ok(Some(if e != 0 {
                format!("{mantissa}e{e}")
            } else {
                mantissa
            }))
        }
        "BOOLEAN" => match col {
            C::Bool(v) => Ok(v[row].map(|b| b.to_string())),
            _ => panic(),
        },
        "TEXT" | "VARIANT" => match col {
            C::Utf8(v) => v[row].as_deref().map(go_string).transpose(),
            _ => panic(),
        },
        kind @ ("ARRAY" | "OBJECT") => {
            if null {
                return Ok(None);
            }
            match col {
                C::Utf8(v) => v[row].as_deref().map(go_string).transpose(),
                // unexpectedArrowStructured (structured types off)
                _ if meta.fields > 0 => {
                    error("structured types must be enabled to use with native arrow")
                }
                _ => match col.arrow_type().go_string() {
                    Some(got) => error(&format!(
                        "semi-structured {kind} arrived as {got}, expected a JSON string"
                    )),
                    None => Err(unsupported(
                        "arrow.DataType.String() of a decimal or struct",
                    )),
                },
            }
        }
        "MAP" => Err(unsupported("a MAP column in an Arrow result")),
        "BINARY" => match col {
            C::Binary(v) => v[row].as_deref().map(go_string).transpose(),
            _ => panic(),
        },
        "DATE" => match col {
            C::Date32(v) => v[row]
                .map(|d| rfc3339_nano(i64::from(d) * 86_400, 0, 0))
                .transpose(),
            _ => panic(),
        },
        "TIME" => {
            let v = match col {
                C::Int(64, v) | C::Int(32, v) => v[row],
                _ if null => None,
                _ => return panic(),
            };
            let Some(v) = v else {
                return Ok(None);
            };
            if !(0..=18).contains(&scale) {
                return Err(unsupported("a TIME scale outside 0..18"));
            }
            let d = v.wrapping_mul(pow10(9 - scale));
            const YEAR1: i64 = -62_135_596_800;
            if d < 0 {
                return Err(unsupported("a negative TIME (before year 1)"));
            }
            rfc3339_nano(YEAR1 + d / 1_000_000_000, d % 1_000_000_000, 0).map(Some)
        }
        "TIMESTAMP_NTZ" | "TIMESTAMP_LTZ" | "TIMESTAMP_TZ" => {
            if null {
                return Ok(None);
            }
            if !(0..=18).contains(&scale) {
                return Err(unsupported("a timestamp scale outside 0..18"));
            }
            let int_at = |c: Option<&C>, bits: u8| -> Option<i64> {
                match c {
                    Some(C::Int(b, v)) if *b == bits => v[row],
                    _ => None,
                }
            };
            let tz = meta.r#type.eq_ignore_ascii_case("TIMESTAMP_TZ");
            let (sec, nsec, tzv) = match col {
                C::Struct(_, f) if tz && f.len() == 2 => {
                    let (Some(v), Some(t)) = (int_at(f.first(), 64), int_at(f.get(1), 32)) else {
                        return panic();
                    };
                    let (s, n) = split_scaled(v, scale);
                    (s, n, Some(t))
                }
                C::Struct(_, f) if tz && f.len() >= 3 => {
                    let (Some(e), Some(n), Some(t)) = (
                        int_at(f.first(), 64),
                        int_at(f.get(1), 32),
                        int_at(f.get(2), 32),
                    ) else {
                        return panic();
                    };
                    (e, n, Some(t))
                }
                C::Struct(_, f) if !tz => {
                    let (Some(e), Some(n)) = (int_at(f.first(), 64), int_at(f.get(1), 32)) else {
                        return panic();
                    };
                    (e, n, None)
                }
                C::Int(64, v) if !tz => {
                    let Some(x) = v[row] else {
                        return panic();
                    };
                    let (s, n) = split_scaled(x, scale);
                    (s, n, None)
                }
                _ => return panic(),
            };
            let off = if let Some(t) = tzv {
                let minutes = t - 1440;
                if minutes.abs() > 100_000 {
                    return Err(unsupported(
                        "a TIMESTAMP_TZ offset beyond Go's int conversion",
                    ));
                }
                minutes * 60
            } else if meta.r#type.eq_ignore_ascii_case("TIMESTAMP_LTZ") {
                ltz_offset(session, sec.saturating_add(nsec.div_euclid(1_000_000_000)))?
            } else {
                0
            };
            rfc3339_nano(sec, nsec, off).map(Some)
        }
        "NULL" | "SLICE" | "CHANGE_TYPE" | "NOT_SUPPORTED" => error("unsupported data type"),
        // FIXED and every unknown type name.
        _ => match col {
            C::Decimal128(_, v) => v[row].map(|n| decimal_string(n, scale)).transpose(),
            C::Int(_, v) => v[row].map(|n| arrow_int(meta, n)).transpose(),
            _ => error("unsupported data type"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let s = Session::default();
        let m = |t: &str| ColumnMeta {
            r#type: t.into(),
            fields: 0,
            scale: 0,
        };
        assert_eq!(
            json_cell(&m("date"), "19000", &s).unwrap(),
            "2022-01-08T00:00:00Z"
        );
        assert_eq!(
            json_cell(&m("timestamp_ntz"), "1700000000.123456789", &s).unwrap(),
            "2023-11-14T22:13:20.123456789Z"
        );
        assert_eq!(
            json_cell(&m("timestamp_ntz"), "-1.5", &s).unwrap(),
            "1969-12-31T23:59:59.5Z"
        );
        assert_eq!(
            json_cell(&m("timestamp_tz"), "1700000000.000000001 1980", &s).unwrap(),
            "2023-11-15T07:13:20.000000001+09:00"
        );
        assert_eq!(
            json_cell(&m("time"), "45296.789", &s).unwrap(),
            "0001-01-01T12:34:56.789Z"
        );
        assert_eq!(json_cell(&m("binary"), "6869", &s).unwrap(), "hi");
        assert_eq!(
            json_cell(&m("binary"), "6g", &s).unwrap_err(),
            go("268002 (22003): encoding/hex: invalid byte: U+0067 'g'")
        );
        assert_eq!(
            json_cell(&m("date"), "1.5", &s).unwrap_err(),
            go("strconv.ParseInt: parsing \"1.5\": invalid syntax")
        );
    }
}
