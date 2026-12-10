//! The version check of Go `queryForColumns`: `reVersion` on `version()`, then
//! `github.com/aquasecurity/go-version` `Parse(...).LessThan(Parse("12"))`.

use schema_rs::Result;

use crate::pq::go;
use crate::pq::strconv::parse_uint;

/// `reVersion` (`([0-9]+(\.[0-9]+)*)`): the first run of digits and dot-separated digits.
fn find_version(v: &str) -> Option<&str> {
    let b = v.as_bytes();
    let start = b.iter().position(u8::is_ascii_digit)?;
    let mut end = start;
    while end < b.len() && b[end].is_ascii_digit() {
        end += 1;
    }
    // (\.[0-9]+)*
    while end + 1 < b.len() && b[end] == b'.' && b[end + 1].is_ascii_digit() {
        end += 1;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
    }
    Some(&v[start..end])
}

/// Whether the server version in `version()` is lower than 12 (Go: the pre-12 column query,
/// without `attgenerated`). Errors are Go's texts.
pub fn less_than_12(v: &str) -> Result<bool> {
    let Some(m) = find_version(v) else {
        return Err(go(format!("malformed version: {v}")));
    };
    let mut segments = Vec::new();
    for s in m.split('.') {
        match parse_uint("ParseUint", s, 64)? {
            Ok(n) => segments.push(n),
            Err(e) => return Err(go(format!("error parsing version: {e}"))),
        }
    }
    // Compare segment by segment, padding with zeros.
    let other = [12u64];
    let n = segments.len().max(other.len());
    for i in 0..n {
        let a = segments.get(i).copied().unwrap_or(0);
        let b = other.get(i).copied().unwrap_or(0);
        if a != b {
            return Ok(a < b);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_like_go() {
        let l = |v: &str| less_than_12(v).ok();
        assert_eq!(
            l(
                "PostgreSQL 9.5.25 on x86_64-pc-linux-gnu (Debian 9.5.25-1.pgdg90+1), compiled by gcc"
            ),
            Some(true)
        );
        assert_eq!(
            l("PostgreSQL 15.10 (Debian 15.10-1.pgdg120+1) on x86_64"),
            Some(false)
        );
        assert_eq!(l("PostgreSQL 12 x"), Some(false));
        assert_eq!(l("PostgreSQL 11.22"), Some(true));
        assert_eq!(l("PostgreSQL 12.0.0"), Some(false));
        assert_eq!(
            l(
                "PostgreSQL 8.0.2 on i686-pc-linux-gnu, compiled by GCC gcc (GCC) 3.4.2 20041017 (Red Hat 3.4.2-6.fc3), Redshift 1.0.12103"
            ),
            Some(true)
        );
        assert_eq!(l("PostgreSQL 18beta1 on x"), Some(false));
        assert_eq!(l("v1.x"), Some(true));
        assert_eq!(
            less_than_12("no digits").err().map(|e| e.to_string()),
            Some("malformed version: no digits".into())
        );
        assert_eq!(
            less_than_12("x 99999999999999999999.1").err().map(|e| e.to_string()),
            Some("error parsing version: strconv.ParseUint: parsing \"99999999999999999999\": value out of range".into())
        );
        assert_eq!(find_version("a 1.2. b"), Some("1.2"));
        assert_eq!(find_version("a 1..2"), Some("1"));
    }
}
