//! The part of `github.com/aquasecurity/go-version` v0.0.1 (`pkg/version`) the driver uses:
//! `version.Parse` and `LessThan`.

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

/// `version.Version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    segments: Vec<u64>,
    pre_release: String,
    build_metadata: String,
}

/// `version.Parse`.
pub(crate) fn parse(v: &str) -> Result<Version> {
    let re = VERSION_RE
        .as_ref()
        .map_err(|e| Error::Unsupported(format!("regex: {e}")))?;
    let Some(m) = re.captures(v) else {
        return Err(Error::Go(format!("malformed version: {v}")));
    };
    let g = |i: usize| m.get(i).map(|x| x.as_str()).unwrap_or("");
    let mut segments = Vec::new();
    for s in g(1).split('.') {
        segments.push(
            s.parse::<u64>().map_err(|e| {
                Error::Unsupported(format!("go-version segment {s:?} of {v:?}: {e}"))
            })?,
        );
    }
    let mut pre = g(7);
    if pre.is_empty() {
        pre = g(4);
    }
    Ok(Version {
        segments,
        pre_release: pre.to_string(),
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
        if !self.pre_release.is_empty() {
            s.push('-');
            s.push_str(&self.pre_release);
        }
        if !self.build_metadata.is_empty() {
            s.push('+');
            s.push_str(&self.build_metadata);
        }
        s
    }

    /// `Version.Compare`. Pre-release ordering (`prerelease.Compare`) is only needed when
    /// the numeric segments are equal.
    /// Two different pre-releases of equal numbers are `Unsupported`.
    fn compare(&self, other: &Version) -> Result<Ordering> {
        if self.string() == other.string() {
            return Ok(Ordering::Equal);
        }
        let n = self.segments.len().max(other.segments.len());
        for i in 0..n {
            let a = self.segments.get(i).copied().unwrap_or(0);
            let b = other.segments.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                o => return Ok(o),
            }
        }
        // prerelease.Compare: no pre-release sorts after any pre-release.
        match (self.pre_release.is_empty(), other.pre_release.is_empty()) {
            (true, true) => return Ok(Ordering::Equal),
            (true, false) => return Ok(Ordering::Greater),
            (false, true) => return Ok(Ordering::Less),
            (false, false) if self.pre_release == other.pre_release => return Ok(Ordering::Equal),
            (false, false) => {}
        }
        Err(Error::Unsupported(format!(
            "go-version pre-release comparison of {:?} and {:?}",
            self.string(),
            other.string()
        )))
    }

    /// `Version.LessThan`.
    pub(crate) fn less_than(&self, other: &Version) -> Result<bool> {
        Ok(self.compare(other)? == Ordering::Less)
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
        assert_eq!(lt("8.0.16-x", "8.0.16"), Some(true));
        assert_eq!(lt("8.0.16", "8.0.16-x"), Some(false));
        assert!(matches!(
            parse("8.0.16-x").and_then(|a| a.less_than(&parse("8.0.16-y")?)),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(
            parse("5.7.44 log"),
            Err(Error::Go("malformed version: 5.7.44 log".into()))
        );
        assert_eq!(parse(""), Err(Error::Go("malformed version: ".into())));
    }
}
