//! gosnowflake `stringToValue` (`converter.go`) for JSON results, followed by
//! `database/sql`'s `convertAssign` into the `*string` / `*sql.NullString` tbls scans into:
//! the Go value each Snowflake type becomes, printed as Go prints it (`time.Time` as
//! `RFC3339Nano`, `[]byte` as its bytes). Errors are Go's texts (`strconv.ParseInt`,
//! `encoding/hex`, gosnowflake's `TIMESTAMP_TZ` errors).

use crate::errors::{Error, Result, SnowflakeError, go};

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
    Ok(crate::gofmt::q(s))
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
                // strings.Repeat("0", 9-len(s)) with a negative count.
                return Err(Error::Unsupported(godiag::crash::panic(
                    "strings: negative Repeat count",
                )));
            }
            let nsec = parse_int(&format!("{frac}{}", "0".repeat(9 - frac.len())))?;
            Ok((sec, nsec))
        }
    }
}

/// `time.Unix(sec, nsec).In(<offset seconds>).Format(time.RFC3339Nano)` (Go's arithmetic
/// for every value, `crate::gotime`).
pub fn rfc3339_nano(sec: i64, nsec: i64, offset: i64) -> Result<String> {
    Ok(crate::gotime::GoTime::unix(sec, nsec).rfc3339_nano(offset))
}

/// `Location(minutes)` (`location.go`): a fixed zone of `minutes * 60` seconds; Go logs the
/// first use of an offset that is not a multiple of 30 minutes within ±12 hours (those are
/// made at init).
pub fn location_offset(minutes: i64) -> i64 {
    static SEEN: std::sync::LazyLock<std::sync::Mutex<std::collections::BTreeSet<i64>>> =
        std::sync::LazyLock::new(Default::default);
    let pregenerated = (-720..=720).contains(&minutes) && minutes % 30 == 0;
    if !pregenerated {
        let mut seen = match SEEN.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if seen.insert(minutes) {
            crate::log::convert_debug("location.go:76", || format!("offset: {minutes}"));
        }
    }
    minutes.wrapping_mul(60)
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
/// `time.LoadLocation` of the parameter, `time.Local` when it is unset or fails to load).
fn ltz_offset(session: &Session, unix: i64) -> Result<i64> {
    use tbls_expr::gotime;
    let loc = match session.timezone.as_deref() {
        None => gotime::process_local(),
        Some(name) => gotime::load_location_named(&schema_rs::gostr::unescape(name))
            .unwrap_or_else(|_| gotime::process_local()),
    };
    Ok(loc.lookup(unix).1)
}

/// `stringToValue` + `convertAssign` to a string, for one non-NULL cell.
pub fn json_cell(meta: &ColumnMeta, value: &str, session: &Session) -> Result<String> {
    crate::log::convert_debug("converter.go:983", || {
        // Values over 1024 bytes are cut (Go slices the bytes) for the log line.
        let shown = if value.len() > 1024 {
            let b = &value.as_bytes()[..1024];
            format!(
                "{}... ({} bytes total)",
                schema_rs::gostr::from_go_bytes(b).into_owned(),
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
            rfc3339_nano(v.wrapping_mul(86_400), 0, 0)
        }
        "time" => {
            let (sec, nsec) = extract_timestamp(value)?;
            // time.Time{}.Add(Duration(sec*1e9 + nsec)).
            let d = sec.wrapping_mul(1_000_000_000).wrapping_add(nsec);
            Ok(crate::gotime::GoTime::default().add(d).rfc3339_nano(0))
        }
        "timestamp_ntz" => {
            let (sec, nsec) = extract_timestamp(value)?;
            rfc3339_nano(sec, nsec, 0)
        }
        "timestamp_ltz" => {
            let (sec, nsec) = extract_timestamp(value)?;
            let unix = crate::gotime::GoTime::unix(sec, nsec).unix_sec();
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
            rfc3339_nano(sec, nsec, location_offset(off.wrapping_sub(1440)))
        }
        // convertAssign of []byte into *string: Go's bytes (ADR-018 escapes when not UTF-8).
        "binary" => match hex_decode(value) {
            Ok(b) => Ok(go_bytes_string(&b)),
            Err(m) => Err(SnowflakeError::with_state(
                ERR_INVALID_BINARY_HEX_FORM,
                SQL_STATE_NUMERIC_VALUE_OUT_OF_RANGE,
                m,
            )
            .into()),
        },
        // jsonToMap(ctx, Fields[0], Fields[1], ...): Go indexes the fields first.
        "map" if meta.fields < 2 => Err(Error::Unsupported(godiag::crash::index_out_of_range(
            meta.fields,
            meta.fields,
        ))),
        // text, real, variant, fixed, decfloat, boolean, object/array/map without
        // structured types (tbls never enables them), and unknown types: the string.
        _ => Ok(value.to_string()),
    }
}

/// arrow-go's `decimal128.Num.ToString(scale)`: the decimal at 128-bit float precision
/// printed with `scale` decimals (exact for every 128-bit value); a negative scale multiplies
/// (shortest form); a scale beyond ±38 indexes past `scaleMultipliers` (Go panics).
fn decimal_string(v: i128, scale: i64) -> Result<String> {
    if !(-38..=38).contains(&scale) {
        return Err(Error::Unsupported(godiag::crash::index_out_of_range(
            scale.unsigned_abs(),
            39,
        )));
    }
    let digits = v.unsigned_abs().to_string();
    let mut out = String::new();
    if v < 0 {
        out.push('-');
    }
    if scale <= 0 {
        out.push_str(&digits);
        if v != 0 {
            for _ in 0..(-scale) {
                out.push('0');
            }
        }
        return Ok(out);
    }
    let s = scale as usize;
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

/// `arrowSnowflakeTimestampToTime`'s `extractEpoch` / `extractFraction` of an `int64` value
/// at `scale` (Go's int64 arithmetic; a zero divisor panics).
fn split_scaled(value: i64, scale: i64) -> Result<(i64, i64)> {
    let p = crate::gotime::pow10_i64(scale);
    if p == 0 {
        return Err(Error::Unsupported(godiag::crash::panic(
            "runtime error: integer divide by zero",
        )));
    }
    Ok((
        value.wrapping_div(p),
        value
            .wrapping_rem(p)
            .wrapping_mul(crate::gotime::pow10_i64(9 - scale)),
    ))
}

/// A Go string of database bytes: text that is not UTF-8 is carried as Go's bytes
/// (ADR-018 escapes, `schema_rs::gostr`).
pub fn go_bytes_string(b: &[u8]) -> String {
    schema_rs::gostr::from_go_bytes(b).into_owned()
}

/// A Go type assertion on an `arrow.Array` that fails: Go panics (D7).
fn assertion_panic(col: &crate::arrow::Column, want: &str) -> Error {
    Error::Unsupported(godiag::crash::panic(format!(
        "interface conversion: arrow.Array is {}, not {want}",
        col.ty.array_type()
    )))
}

fn is_type(col: &crate::arrow::Column, want: &crate::arrow::ArrowType) -> bool {
    &col.ty == want
}

/// `Struct.Field(k)` (Go indexes the children slice).
fn child(col: &crate::arrow::Column, k: usize) -> Result<&crate::arrow::Column> {
    let c = col.children();
    c.get(k)
        .ok_or_else(|| Error::Unsupported(godiag::crash::index_out_of_range(k, c.len())))
}

/// `Field(k).(*array.Int64).Int64Values()[row]` (and Int32/Int16 likewise): the raw value.
fn child_int(col: &crate::arrow::Column, k: usize, bits: u8, row: usize) -> Result<i64> {
    let c = child(col, k)?;
    let want = crate::arrow::ArrowType::Int { bits, signed: true };
    if c.ty != want {
        return Err(assertion_panic(c, &want.array_type()));
    }
    c.int(row)
        .ok_or_else(|| Error::Unsupported(godiag::crash::index_out_of_range(row, c.len())))
}

/// gosnowflake `arrowToValue` (higher precision, structured types and DECFLOAT mapping
/// off, as tbls runs it) followed by `convertAssign` to a string, for row `row` of `col`:
/// Go's values, its error texts, and its panics where a type assertion fails (D7).
pub fn arrow_cell(
    meta: &ColumnMeta,
    col: &crate::arrow::Column,
    row: usize,
    session: &Session,
) -> Result<Option<String>> {
    use crate::arrow::{ArrowType as T, Data};
    let error = |text: &str| -> Result<Option<String>> { Err(go(text)) };
    let null = col.is_null(row);
    let scale = meta.scale;
    let utf8 = T::Utf8;
    let bytes_at =
        |c: &crate::arrow::Column| -> Option<String> { c.bytes(row).map(go_bytes_string) };
    // types.GetSnowflakeType(strings.ToUpper(type)): an unknown name is FIXED (the zero
    // value of the map lookup).
    match crate::gofmt::to_upper(&meta.r#type).as_str() {
        "REAL" => {
            if !is_type(col, &T::Float(64)) {
                return Err(assertion_panic(col, "*array.Float64"));
            }
            if null {
                return Ok(None);
            }
            match &col.data {
                Data::Floats(v) => Ok(v.get(row).map(|f| crate::gojson::format_float_g(*f))),
                _ => Ok(None),
            }
        }
        "DECFLOAT" => {
            if !matches!(col.ty, T::Struct(_)) {
                return Err(assertion_panic(col, "*array.Struct"));
            }
            if null {
                return Ok(None);
            }
            let exponent = child_int(col, 0, 16, row)?;
            let m = child(col, 1)?;
            if m.ty != T::Binary {
                return Err(assertion_panic(m, "*array.Binary"));
            }
            let b = m.bytes(row).unwrap_or_default();
            if b.len() > 16 {
                let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
                return error(&format!(
                    "failed to parse mantissa bytes: {hex}, error: input byte slice is too long (max 16 bytes)"
                ));
            }
            if b.is_empty() {
                // parseTwosComplementBigEndian reads b[0].
                return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0)));
            }
            // parseTwosComplementBigEndian
            let mut mv: i128 = if b[0] & 0x80 != 0 { -1 } else { 0 };
            for &x in b {
                mv = (mv << 8) | i128::from(x);
            }
            let ms = mv.to_string();
            if ms == "0" {
                return Ok(Some("0".into()));
            }
            let negative = mv < 0;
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
        "BOOLEAN" => {
            if !is_type(col, &T::Bool) {
                return Err(assertion_panic(col, "*array.Boolean"));
            }
            if null {
                return Ok(None);
            }
            match &col.data {
                Data::Bools(v) => Ok(v.get(row).map(|b| b.to_string())),
                _ => Ok(None),
            }
        }
        "TEXT" | "VARIANT" => {
            if !is_type(col, &utf8) {
                return Err(assertion_panic(col, "*array.String"));
            }
            if null {
                return Ok(None);
            }
            Ok(bytes_at(col))
        }
        kind @ ("ARRAY" | "OBJECT") => {
            if null {
                return Ok(None);
            }
            if is_type(col, &utf8) {
                return Ok(bytes_at(col));
            }
            // unexpectedArrowStructured (structured types off)
            if meta.fields > 0 {
                return error("structured types must be enabled to use with native arrow");
            }
            error(&format!(
                "semi-structured {kind} arrived as {}, expected a JSON string",
                col.ty.go_string()
            ))
        }
        "MAP" => {
            if null {
                return Ok(None);
            }
            if is_type(col, &utf8) {
                // jsonToMap(ctx, Fields[0], Fields[1], ...): the text (structured types off).
                if meta.fields < 2 {
                    return Err(Error::Unsupported(godiag::crash::index_out_of_range(
                        meta.fields,
                        meta.fields,
                    )));
                }
                return Ok(bytes_at(col));
            }
            error("structured types must be enabled to use with native arrow")
        }
        "BINARY" => {
            if !is_type(col, &T::Binary) {
                return Err(assertion_panic(col, "*array.Binary"));
            }
            if null {
                return Ok(None);
            }
            Ok(bytes_at(col))
        }
        "DATE" => {
            if !is_type(col, &T::Date32) {
                return Err(assertion_panic(col, "*array.Date32"));
            }
            if null {
                return Ok(None);
            }
            let d = col.int(row).unwrap_or(0);
            rfc3339_nano(d.wrapping_mul(86_400), 0, 0).map(Some)
        }
        "TIME" => {
            if null {
                return Ok(None);
            }
            let v = if matches!(
                col.ty,
                T::Int {
                    bits: 64 | 32,
                    signed: true
                }
            ) {
                col.int(row).unwrap_or(0)
            } else {
                return Err(assertion_panic(col, "*array.Int32"));
            };
            let d = v.wrapping_mul(crate::gotime::pow10_i64(9 - scale));
            Ok(Some(
                crate::gotime::GoTime::default().add(d).rfc3339_nano(0),
            ))
        }
        t @ ("TIMESTAMP_NTZ" | "TIMESTAMP_LTZ" | "TIMESTAMP_TZ") => {
            if null {
                return Ok(None);
            }
            let is_struct = matches!(col.ty, T::Struct(_));
            let (time, tz_minutes) = if t == "TIMESTAMP_TZ" {
                if !is_struct {
                    return Err(assertion_panic(col, "*array.Struct"));
                }
                if col.children().len() == 2 {
                    let v = child_int(col, 0, 64, row)?;
                    let tz = child_int(col, 1, 32, row)?;
                    let (e, f) = split_scaled(v, scale)?;
                    (crate::gotime::GoTime::unix(e, f), Some(tz))
                } else {
                    let e = child_int(col, 0, 64, row)?;
                    let f = child_int(col, 1, 32, row)?;
                    let tz = child_int(col, 2, 32, row)?;
                    (crate::gotime::GoTime::unix(e, f), Some(tz))
                }
            } else if is_struct {
                let e = child_int(col, 0, 64, row)?;
                let f = child_int(col, 1, 32, row)?;
                (crate::gotime::GoTime::unix(e, f), None)
            } else {
                if !matches!(
                    col.ty,
                    T::Int {
                        bits: 64,
                        signed: true
                    }
                ) {
                    return Err(assertion_panic(col, "*array.Int64"));
                }
                let (e, f) = split_scaled(col.int(row).unwrap_or(0), scale)?;
                (crate::gotime::GoTime::unix(e, f), None)
            };
            let off = match tz_minutes {
                // Location(int(timezone) - 1440)
                Some(m) => location_offset(m.wrapping_sub(1440)),
                None if t == "TIMESTAMP_LTZ" => ltz_offset(session, time.unix_sec())?,
                None => 0,
            };
            Ok(Some(time.rfc3339_nano(off)))
        }
        "NULL" | "SLICE" | "CHANGE_TYPE" | "NOT_SUPPORTED" => error("unsupported data type"),
        // FIXED and every unknown type name.
        _ => match (&col.ty, &col.data) {
            (T::Decimal { bits: 128, .. }, Data::Decimals(v)) => {
                if null {
                    return Ok(None);
                }
                v.get(row).map(|n| decimal_string(*n, scale)).transpose()
            }
            (T::Int { signed: true, .. }, Data::Ints(v)) => {
                if null {
                    return Ok(None);
                }
                v.get(row).map(|n| arrow_int(meta, *n)).transpose()
            }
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
