//! The part of `github.com/aquasecurity/go-version` v0.0.1 (`pkg/version`, `pkg/part`,
//! `pkg/prerelease`) the driver uses: `version.Parse` and `LessThan`, with its pre-release
//! comparison (dot-separated parts: numbers, strings and the `*`/`x`/`X` wildcard).

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;
use schema_rs::{Error, Result};

/// `versionRegex` (`^` + regex + `$`).
static VERSION_RE: LazyLock<std::result::Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^v?([0-9]+(\.[0-9]+)*)",
        r"(-([0-9]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)|(-?([A-Za-z\-~]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)))?",
        r"(\+([0-9A-Za-z\-~]+(\.[0-9A-Za-z\-~]+)*))?$"
    ))
});

/// A `part.Part` of a pre-release (`part.NewPart`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Uint(u64),
    /// `part.Any(true)` (`*`, `x`, `X`).
    Any,
    Str(String),
}

impl Part {
    fn new(s: &str) -> Part {
        if let Ok(n) = parse_uint(s) {
            return Part::Uint(n);
        }
        if matches!(s, "*" | "x" | "X") {
            return Part::Any;
        }
        Part::Str(s.to_string())
    }

    /// `Part.Compare`.
    fn compare(&self, other: &Part) -> i32 {
        match (self, other) {
            (Part::Any, _) | (_, Part::Any) => 0,
            (Part::Uint(a), Part::Uint(b)) => match a.cmp(b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            },
            (Part::Uint(_), Part::Str(_)) => -1,
            (Part::Str(_), Part::Uint(_)) => 1,
            (Part::Str(a), Part::Str(b)) => match a.cmp(b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            },
        }
    }

    /// `fmt.Sprint(part)`.
    fn string(&self) -> String {
        match self {
            Part::Uint(n) => n.to_string(),
            Part::Any => "true".into(),
            Part::Str(s) => s.clone(),
        }
    }
}

/// `part.Parts`.
type Parts = Vec<Part>;

/// `Parts.IsAny`, `Parts.IsNull`.
fn is_any(p: &Parts) -> bool {
    p.contains(&Part::Any)
}
fn is_null(p: &Parts) -> bool {
    is_any(p) || p.is_empty()
}

/// `Parts.Compare(Parts)`.
fn compare_parts(a: &Parts, b: &Parts) -> i32 {
    if is_any(b) {
        return 0;
    }
    if a == b {
        return 0;
    }
    for i in 0..a.len().max(b.len()) {
        let (Some(l), Some(r)) = (a.get(i), b.get(i)) else {
            return if a.get(i).is_none() { -1 } else { 1 };
        };
        if *l == Part::Any || *r == Part::Any {
            return 0;
        }
        let c = l.compare(r);
        if c != 0 {
            return c;
        }
    }
    0
}

/// `strconv.ParseUint(s, 10, 64)`'s error text (`part.NewUint64`).
fn parse_uint(s: &str) -> std::result::Result<u64, String> {
    let syntax = || format!("strconv.ParseUint: parsing {}: invalid syntax", quote(s));
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(syntax());
    }
    s.parse::<u64>().map_err(|_| {
        format!(
            "strconv.ParseUint: parsing {}: value out of range",
            quote(s)
        )
    })
}

fn quote(s: &str) -> String {
    gojson::quote::quote_bytes_str(s.as_bytes())
}

/// `version.Version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    segments: Vec<u64>,
    pre_release: Parts,
    build_metadata: String,
}

/// `version.Parse`.
pub(crate) fn parse(v: &str) -> Result<Version> {
    let re = VERSION_RE
        .as_ref()
        .map_err(|e| Error::Go(format!("internal error: version regex: {e}")))?;
    let Some(m) = re.captures(v) else {
        return Err(Error::Go(format!("malformed version: {v}")));
    };
    let g = |i: usize| m.get(i).map(|x| x.as_str()).unwrap_or("");
    let mut segments = Vec::new();
    for s in g(1).split('.') {
        segments.push(parse_uint(s).map_err(|e| Error::Go(format!("error parsing version: {e}")))?);
    }
    let mut pre = g(7);
    if pre.is_empty() {
        pre = g(4);
    }
    let pre_release = if pre.is_empty() {
        Vec::new()
    } else {
        pre.split('.').map(Part::new).collect()
    };
    Ok(Version {
        segments,
        pre_release,
        build_metadata: g(10).to_string(),
    })
}

impl Version {
    /// `Version.String()`.
    fn string(&self) -> String {
        let mut s = self
            .segments
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".");
        if !is_null(&self.pre_release) {
            s.push('-');
            let p: Vec<String> = self.pre_release.iter().map(Part::string).collect();
            s.push_str(&p.join("."));
        }
        if !self.build_metadata.is_empty() {
            s.push('+');
            s.push_str(&self.build_metadata);
        }
        s
    }

    /// `Version.Compare`.
    fn compare(&self, other: &Version) -> i32 {
        if self.string() == other.string() {
            return 0;
        }
        // Normalize (trailing zero segments dropped), then pad with zeros.
        let norm = |s: &[u64]| -> Parts {
            let mut v: Vec<u64> = s.to_vec();
            while v.last() == Some(&0) {
                v.pop();
            }
            v.into_iter().map(Part::Uint).collect()
        };
        let mut p1 = norm(&self.segments);
        let mut p2 = norm(&other.segments);
        let n = p1.len().max(p2.len());
        p1.resize(n, Part::Uint(0));
        p2.resize(n, Part::Uint(0));
        let r = compare_parts(&p1, &p2);
        if r != 0 {
            return r;
        }
        // prerelease.Compare
        let (a, b) = (&self.pre_release, &other.pre_release);
        if a == b || is_any(a) || is_any(b) {
            return 0;
        }
        if is_null(a) {
            return 1;
        }
        if is_null(b) {
            return -1;
        }
        compare_parts(a, b)
    }

    /// `Version.LessThan`.
    pub(crate) fn less_than(&self, other: &Version) -> Result<bool> {
        Ok(self.compare(other) < 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lt(a: &str, b: &str) -> Option<bool> {
        let a = parse(a).ok()?;
        let b = parse(b).ok()?;
        a.less_than(&b).ok()
    }

    #[test]
    fn parse_and_compare() {
        assert_eq!(lt("5.6.51", "5.7.6"), Some(true));
        assert_eq!(lt("8.4.13", "8.0.16"), Some(false));
        assert_eq!(lt("8.0.16", "8.0.16"), Some(false));
        assert_eq!(lt("10.5.29", "10.2.1"), Some(false));
        assert_eq!(lt("10.2", "10.2.0"), Some(false));
        assert_eq!(lt("10.1.48", "10.2"), Some(true));
        // Pre-release only matters when the numbers are equal.
        assert_eq!(lt("8.0.36-0ubuntu0.22.04.1", "8.0.16"), Some(false));
        assert_eq!(lt("5.7.44-log", "8.0.16"), Some(true));
        assert_eq!(lt("8.0.16-y", "8.0.16"), Some(true));
        assert_eq!(lt("8.0.16", "8.0.16-y"), Some(false));
        // `x` is a wildcard: the pre-release is null and compares equal.
        assert_eq!(lt("8.0.16-x", "8.0.16"), Some(false));
        // prerelease.Compare of two pre-releases (pkg/prerelease tests).
        assert_eq!(lt("1.0.0-alpha", "1.0.0-beta"), Some(true));
        assert_eq!(lt("1.0.0-alpha.10", "1.0.0-alpha.2"), Some(false));
        assert_eq!(lt("1.0.0-alpha.1", "1.0.0-beta"), Some(true));
        assert_eq!(lt("1.0.0-1", "1.0.0-2"), Some(true));
        assert_eq!(lt("1.0.0-1", "1.0.0-a"), Some(true));
        assert_eq!(
            parse("5.7.44 log"),
            Err(Error::Go("malformed version: 5.7.44 log".into()))
        );
        assert_eq!(parse(""), Err(Error::Go("malformed version: ".into())));
        assert_eq!(
            parse("99999999999999999999.1"),
            Err(Error::Go(
                "error parsing version: strconv.ParseUint: parsing \"99999999999999999999\": value out of range"
                    .into()
            ))
        );
    }
}
