//! lib/pq `array.go`: `parseArray` and the two `pq.Array` destinations tbls scans into
//! (`*[]sql.NullString` through `GenericArray`, `*[]string` through `StringArray`).

use schema_rs::Result;

use crate::pq::{go, unsupported};

/// Go `%q` of a single byte (`fmt` `%q` of a `byte` is a rune literal).
fn quote_byte(b: u8) -> String {
    match b {
        b'\'' => "'\\''".into(),
        b'\\' => "'\\\\'".into(),
        b'\n' => "'\\n'".into(),
        b'\t' => "'\\t'".into(),
        b'\r' => "'\\r'".into(),
        0x07 => "'\\a'".into(),
        0x08 => "'\\b'".into(),
        0x0C => "'\\f'".into(),
        0x0B => "'\\v'".into(),
        0x20..=0x7E => format!("'{}'", b as char),
        0x00..=0x1F | 0x7F => format!("'\\x{b:02x}'"),
        // A byte >= 0x80 is the rune U+0080..U+00FF: printable (strconv.IsPrint) from
        // U+00A1 except the soft hyphen U+00AD.
        0xA1..=0xFF if b != 0xAD => format!("'{}'", char::from(b)),
        _ => format!("'\\u{:04x}'", u32::from(b)),
    }
}

/// Array elements; `None` is an unquoted `NULL`.
pub type Elems = Vec<Option<Vec<u8>>>;

/// lib/pq `parseArray(src, del)`: dimensions and elements (`None` is an unquoted `NULL`).
pub fn parse_array(src: &[u8], del: &[u8]) -> Result<(Vec<usize>, Elems)> {
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut elems: Vec<Option<Vec<u8>>> = Vec::new();
    if src.is_empty() || src[0] != b'{' {
        return Err(go("pq: unable to parse array; expected '{' at offset 0"));
    }
    let unexpected = |b: u8, i: usize| {
        go(format!(
            "pq: unable to parse array; unexpected {} at offset {i}",
            quote_byte(b)
        ))
    };
    let mut dims: Vec<usize>;
    // Open:
    let mut closed = false;
    while i < src.len() {
        match src[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                closed = true;
                break;
            }
            _ => break,
        }
    }
    if !closed {
        dims = vec![0; i];
        'element: loop {
            // Element:
            while i < src.len() {
                match src[i] {
                    b'{' => {
                        if depth == dims.len() {
                            break;
                        }
                        depth += 1;
                        dims[depth - 1] = 0;
                        i += 1;
                    }
                    b'"' => {
                        let mut elem = Vec::new();
                        let mut escape = false;
                        i += 1;
                        let mut done = false;
                        while i < src.len() {
                            if escape {
                                elem.push(src[i]);
                                escape = false;
                            } else {
                                match src[i] {
                                    b'\\' => escape = true,
                                    b'"' => {
                                        elems.push(Some(elem.clone()));
                                        i += 1;
                                        done = true;
                                        break;
                                    }
                                    b => elem.push(b),
                                }
                            }
                            i += 1;
                        }
                        // Go breaks out of Element either way (end of input or closing quote).
                        let _ = done;
                        break;
                    }
                    _ => {
                        let start = i;
                        while i < src.len() {
                            if src[i..].starts_with(del) || src[i] == b'}' {
                                let elem = &src[start..i];
                                if elem.is_empty() {
                                    return Err(unexpected(src[i], i));
                                }
                                if elem == b"NULL" {
                                    elems.push(None);
                                } else {
                                    elems.push(Some(elem.to_vec()));
                                }
                                break;
                            }
                            i += 1;
                        }
                        break;
                    }
                }
            }
            while i < src.len() {
                if src[i..].starts_with(del) && depth > 0 {
                    dims[depth - 1] += 1;
                    i += del.len();
                    continue 'element;
                } else if src[i] == b'}' && depth > 0 {
                    dims[depth - 1] += 1;
                    depth -= 1;
                    i += 1;
                } else {
                    return Err(unexpected(src[i], i));
                }
            }
            break;
        }
    } else {
        dims = Vec::new();
    }
    // Close:
    while i < src.len() {
        if src[i] == b'}' && depth > 0 {
            depth -= 1;
            i += 1;
        } else {
            return Err(unexpected(src[i], i));
        }
    }
    if depth > 0 {
        return Err(go(format!(
            "pq: unable to parse array; expected '}}' at offset {i}"
        )));
    }
    for d in &dims {
        // Go: `len(elems) % d` panics for d == 0 (integer divide by zero).
        if *d == 0 {
            return Err(unsupported("pq: array dimension of length 0 (Go panics)"));
        }
        if !elems.len().is_multiple_of(*d) {
            return Err(go(
                "pq: multidimensional arrays must have elements with matching dimensions",
            ));
        }
    }
    Ok((dims, elems))
}

fn utf8(b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(|_| unsupported("array element is not UTF-8"))
}

fn dims_text(dims: &[usize]) -> String {
    let parts: Vec<String> = dims.iter().map(|d| d.to_string()).collect();
    format!("[{}]", parts.join("]["))
}

/// `pq.Array(&[]sql.NullString)` (`GenericArray.Scan`): `None` for SQL NULL (a nil slice).
pub fn scan_null_string_array(src: Option<&[u8]>) -> Result<Option<Vec<Option<String>>>> {
    let Some(src) = src else { return Ok(None) };
    let (dims, elems) = parse_array(src, b",")?;
    if dims.len() > 1 {
        return Err(go(format!(
            "pq: scanning from multidimensional ARRAY{} is not implemented",
            dims_text(&dims)
        )));
    }
    let mut out = Vec::with_capacity(elems.len());
    for e in elems {
        out.push(match e {
            None => None,
            Some(b) => Some(utf8(b)?),
        });
    }
    Ok(Some(out))
}

/// `pq.Array(&[]string)` (`StringArray.Scan`) into a fresh (nil) slice.
pub fn scan_string_array(src: Option<&[u8]>) -> Result<Option<Vec<String>>> {
    let Some(src) = src else { return Ok(None) };
    let (dims, elems) = parse_array(src, b",")?;
    if dims.len() > 1 {
        return Err(go(format!(
            "pq: cannot convert ARRAY{} to StringArray",
            dims_text(&dims)
        )));
    }
    let mut out = Vec::with_capacity(elems.len());
    for (i, e) in elems.into_iter().enumerate() {
        match e {
            None => {
                return Err(go(format!(
                    "pq: parsing array element index {i}: cannot convert nil to string"
                )));
            }
            Some(b) => out.push(utf8(b)?),
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[Option<&str>]) -> Option<Vec<Option<String>>> {
        Some(v.iter().map(|o| o.map(str::to_string)).collect())
    }

    #[test]
    fn arrays_like_lib_pq() {
        let p = |t: &str| scan_null_string_array(Some(t.as_bytes())).ok();
        assert_eq!(p("{}"), Some(s(&[])));
        assert_eq!(p("{a,b}"), Some(s(&[Some("a"), Some("b")])));
        assert_eq!(
            p(r#"{"a b","NULL",NULL,"q\"x","b\\s",日本}"#),
            Some(s(&[
                Some("a b"),
                Some("NULL"),
                None,
                Some("q\"x"),
                Some("b\\s"),
                Some("日本")
            ]))
        );
        assert_eq!(p("{{a,b},{c,d}}").map(|_| ()), None);
        assert_eq!(scan_null_string_array(None).ok(), Some(None));
        assert_eq!(
            scan_null_string_array(Some(b"{{a},{b}}"))
                .err()
                .map(|e| e.to_string()),
            Some("pq: scanning from multidimensional ARRAY[2][1] is not implemented".into())
        );
        assert_eq!(
            scan_null_string_array(Some(b"x"))
                .err()
                .map(|e| e.to_string()),
            Some("pq: unable to parse array; expected '{' at offset 0".into())
        );
        assert_eq!(
            scan_null_string_array(Some(b"{a,,b}"))
                .err()
                .map(|e| e.to_string()),
            Some("pq: unable to parse array; unexpected ',' at offset 3".into())
        );
        assert_eq!(
            scan_string_array(Some(b"{a,NULL}"))
                .err()
                .map(|e| e.to_string()),
            Some("pq: parsing array element index 1: cannot convert nil to string".into())
        );
        assert_eq!(
            scan_string_array(Some(b"{x,\"y,z\"}")).ok(),
            Some(Some(vec!["x".to_string(), "y,z".to_string()]))
        );
    }
}
