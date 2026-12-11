//! Port of `github.com/aquasecurity/go-version/pkg/version` v0.0.1 (with its `part` and
//! `prerelease` packages): the constraint check behind `requiredVersion`.

use crate::error::{Result, go_err};
use crate::gostr::go_trim_space;
use regex::Regex;
use std::cmp::Ordering;
use std::sync::LazyLock;

/// Go `regex` (the version grammar). `\s` is spelled out: Go's is ASCII-only.
const VERSION_RE: &str = r"v?([0-9]+(\.[0-9]+)*)(-([0-9]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)|(-?([A-Za-z\-~]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)))?(\+([0-9A-Za-z\-~]+(\.[0-9A-Za-z\-~]+)*))?";

/// The operators (Go iterates a map to build the alternation; every order gives the same
/// matches, since at most one operator can be followed by a version at any position).
const OPS: &str = r"==|=>|=<|!=|>=|<=|~>|=|>|<|~|\^|";

static VERSION_REGEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(&format!("^(?:{VERSION_RE})$")).ok());
static CONSTRAINT_REGEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(&format!(r"({OPS})[\t\n\x0C\r ]*({VERSION_RE})")).ok());
static VALID_CONSTRAINT_REGEX: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^[\t\n\x0C\r ]*([\t\n\x0C\r ]*({OPS})[\t\n\x0C\r ]*({VERSION_RE})[\t\n\x0C\r ]*,?)*[\t\n\x0C\r ]*$"
    ))
    .ok()
});

fn re(r: &'static LazyLock<Option<Regex>>) -> Result<&'static Regex> {
    let Some(re) = r.as_ref() else {
        unreachable!("hashicorp/go-version's regexes are constants that compile (unit tests)");
    };
    Ok(re)
}

/// Go `part.Part` values that versions are made of.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Uint(u64),
    /// `part.Any` (`*`, `x`, `X`).
    Any,
    Str(String),
}

impl Part {
    fn new(s: &str) -> Part {
        if let Some(n) = parse_uint(s) {
            return Part::Uint(n);
        }
        if s == "*" || s == "x" || s == "X" {
            return Part::Any;
        }
        Part::Str(s.to_string())
    }

    fn is_any(&self) -> bool {
        matches!(self, Part::Any)
    }

    fn compare(&self, other: &Part) -> i32 {
        if self == other {
            return 0;
        }
        match (self, other) {
            (Part::Any, _) => 0,
            (_, Part::Any) => 0,
            (Part::Uint(a), Part::Uint(b)) => {
                if a < b {
                    -1
                } else {
                    1
                }
            }
            (Part::Uint(_), Part::Str(_)) => -1,
            (Part::Str(_), Part::Uint(_)) => 1,
            (Part::Str(a), Part::Str(b)) => match a.as_str().cmp(b.as_str()) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            },
        }
    }

    fn to_go_string(&self) -> String {
        match self {
            Part::Uint(n) => n.to_string(),
            // fmt.Sprint of part.Any (a bool)
            Part::Any => "true".to_string(),
            Part::Str(s) => s.clone(),
        }
    }
}

/// `strconv.ParseUint(s, 10, 64)` success.
fn parse_uint(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Go `part.Parts`; `None` is a nil slice (it differs from an empty one for
/// `reflect.DeepEqual`).
type Parts = Option<Vec<Part>>;

fn parts_slice(p: &Parts) -> &[Part] {
    p.as_deref().unwrap_or(&[])
}

fn parts_is_any(p: &[Part]) -> bool {
    p.iter().any(Part::is_any)
}

fn parts_is_null(p: &[Part]) -> bool {
    parts_is_any(p) || p.is_empty()
}

/// Go `Parts.Compare(other Parts)`.
fn parts_compare(a: &Parts, b: &Parts) -> i32 {
    if parts_is_any(parts_slice(b)) {
        return 0;
    }
    if a == b {
        return 0;
    }
    let (a, b) = (parts_slice(a), parts_slice(b));
    let n = a.len().max(b.len());
    for i in 0..n {
        let (l, r) = (a.get(i), b.get(i));
        let (Some(l), Some(r)) = (l, r) else {
            return if l.is_none() { -1 } else { 1 };
        };
        if l.is_any() || r.is_any() {
            return 0;
        }
        let c = l.compare(r);
        if c != 0 {
            return c;
        }
    }
    0
}

/// Go `prerelease.Compare`.
fn prerelease_compare(p1: &Parts, p2: &Parts) -> i32 {
    if p1 == p2 {
        return 0;
    }
    let (s1, s2) = (parts_slice(p1), parts_slice(p2));
    if parts_is_any(s1) || parts_is_any(s2) {
        return 0;
    }
    if parts_is_null(s1) {
        return 1;
    }
    if parts_is_null(s2) {
        return -1;
    }
    parts_compare(p1, p2)
}

/// Go `version.Version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    segments: Vec<u64>,
    pre_release: Parts,
    build_metadata: String,
}

impl Version {
    /// Go `version.Parse`.
    pub fn parse(v: &str) -> Result<Version> {
        let Some(m) = re(&VERSION_REGEX)?.captures(v) else {
            return Err(go_err(format!("malformed version: {v}")));
        };
        let g = |i: usize| m.get(i).map(|x| x.as_str()).unwrap_or("");
        let mut segments = Vec::new();
        for s in g(1).split('.') {
            match s.parse::<u64>() {
                Ok(n) => segments.push(n),
                Err(_) => {
                    return Err(go_err(format!(
                        "error parsing version: strconv.ParseUint: parsing \"{s}\": value out of range"
                    )));
                }
            }
        }
        let mut pre = g(7);
        if pre.is_empty() {
            pre = g(4);
        }
        let pre_release = if pre.is_empty() {
            None
        } else {
            Some(pre.split('.').map(Part::new).collect())
        };
        Ok(Version {
            segments,
            pre_release,
            build_metadata: g(10).to_string(),
        })
    }

    /// Go `Version.String`.
    pub fn to_go_string(&self) -> String {
        let mut s = self
            .segments
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".");
        if !parts_is_null(parts_slice(&self.pre_release)) {
            s.push('-');
            s.push_str(
                &parts_slice(&self.pre_release)
                    .iter()
                    .map(Part::to_go_string)
                    .collect::<Vec<_>>()
                    .join("."),
            );
        }
        if !self.build_metadata.is_empty() {
            s.push('+');
            s.push_str(&self.build_metadata);
        }
        s
    }

    /// Go `Version.Compare`.
    pub fn compare(&self, other: &Version) -> i32 {
        if self.to_go_string() == other.to_go_string() {
            return 0;
        }
        let normalize = |s: &[u64]| -> Vec<u64> {
            let mut v = s.to_vec();
            while v.last() == Some(&0) {
                v.pop();
            }
            v
        };
        let mut p1 = normalize(&self.segments);
        let mut p2 = normalize(&other.segments);
        let n = p1.len().max(p2.len());
        p1.resize(n, 0);
        p2.resize(n, 0);
        for (a, b) in p1.iter().zip(&p2) {
            if a != b {
                return if a < b { -1 } else { 1 };
            }
        }
        prerelease_compare(&self.pre_release, &other.pre_release)
    }

    fn pessimistic_bump(&self) -> Version {
        let mut v = self.clone();
        let size = v.segments.len();
        if size == 1 {
            v.segments[0] = v.segments[0].wrapping_add(1);
            return v;
        }
        v.segments[size - 1] = 0;
        v.segments[size - 2] = v.segments[size - 2].wrapping_add(1);
        v.pre_release = Some(Vec::new());
        v.build_metadata.clear();
        v
    }

    fn tilde_bump(&self) -> Version {
        let mut v = self.clone();
        if v.segments.len() == 2 {
            v.segments[1] = v.segments[1].wrapping_add(1);
            return v;
        }
        v.pessimistic_bump()
    }

    fn caret_bump(&self) -> Version {
        let mut v = self.clone();
        let found = v.segments.iter().position(|&s| s != 0);
        match found {
            Some(i) => {
                v.segments[i] = v.segments[i].wrapping_add(1);
                for s in &mut v.segments[i + 1..] {
                    *s = 0;
                }
            }
            None => {
                let last = v.segments.len() - 1;
                v.segments[last] = v.segments[last].wrapping_add(1);
            }
        }
        v.pre_release = Some(Vec::new());
        v.build_metadata.clear();
        v
    }
}

#[derive(Debug, Clone)]
struct Constraint {
    version: Version,
    operator: String,
}

impl Constraint {
    fn new(c: &str) -> Result<Constraint> {
        let Some(m) = re(&CONSTRAINT_REGEX)?.captures(c) else {
            return Err(go_err(format!("improper constraint: {c}")));
        };
        let op = m.get(1).map(|x| x.as_str()).unwrap_or("");
        let ver = m.get(2).map(|x| x.as_str()).unwrap_or("");
        let version = Version::parse(ver).map_err(|e| match e {
            crate::error::Error::Go(msg) => go_err(format!("version parse error ({ver}): {msg}")),
            u => u,
        })?;
        Ok(Constraint {
            version,
            operator: op.to_string(),
        })
    }

    fn check(&self, v: &Version) -> bool {
        let c = &self.version;
        match self.operator.as_str() {
            "" | "=" | "==" => v.compare(c) == 0,
            "!=" => v.compare(c) != 0,
            ">" => v.compare(c) > 0,
            "<" => v.compare(c) < 0,
            ">=" | "=>" => v.compare(c) >= 0,
            "<=" | "=<" => v.compare(c) <= 0,
            "~>" => v.compare(c) >= 0 && v.compare(&c.pessimistic_bump()) < 0,
            "~" => v.compare(c) >= 0 && v.compare(&c.tilde_bump()) < 0,
            "^" => v.compare(c) >= 0 && v.compare(&c.caret_bump()) < 0,
            _ => false,
        }
    }
}

/// Go `version.Constraints`.
#[derive(Debug, Clone)]
pub struct Constraints {
    constraints: Vec<Vec<Constraint>>,
}

impl Constraints {
    /// Go `version.NewConstraints`.
    pub fn new(v: &str) -> Result<Constraints> {
        let mut css = Vec::new();
        for vv in v.split("||") {
            if !re(&VALID_CONSTRAINT_REGEX)?.is_match(vv) {
                return Err(go_err(format!("improper constraint: {vv}")));
            }
            let mut ss: Vec<String> = re(&CONSTRAINT_REGEX)?
                .find_iter(vv)
                .map(|m| m.as_str().to_string())
                .collect();
            if ss.is_empty() {
                ss.push(go_trim_space(vv).to_string());
            }
            let mut cs = Vec::new();
            for single in &ss {
                cs.push(Constraint::new(single)?);
            }
            css.push(cs);
        }
        Ok(Constraints { constraints: css })
    }

    /// Go `Constraints.Check`.
    pub fn check(&self, v: &Version) -> bool {
        self.constraints
            .iter()
            .any(|cs| cs.iter().all(|c| c.check(v)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_check_cases() {
        let cases: &[(&str, &str, bool)] = &[
            ("=2.0.0", "1.2.3", false),
            ("=4.1-alpha", "4.1.0-alpha", true),
            ("=4.1", "4.1.0-alpha.1", false),
            ("<0", "0.0.0-alpha", true),
            ("<=11", "11.2.3", false),
            (">11", "11.1.0", true),
            ("~> 1.0.7", "1.0.7.5", true),
            ("~> 2.1.0-a", "2.2.0-alpha", true),
            ("^1.2.0", "1.2.1-alpha.1", true),
            ("^0.0", "0.1.4", false),
            ("> 1.0 < 1.2 || >3.0", "1.5", false),
            ("> 1.0\t< 1.2 || >3.0", "1.1", true),
            (">= 1.0.0, <= 1.2.0+security-01", "1.2.0", true),
            (">= 1.0.0, < 1.2.0+security-01", "1.2.0", false),
            (">1.2.3", "1.02.4", true),
            ("<1.3.09", "1.05.4", false),
        ];
        for (c, v, want) in cases {
            let cs = Constraints::new(c).unwrap();
            let ver = Version::parse(v).unwrap();
            assert_eq!(cs.check(&ver), *want, "{c} {v}");
        }
    }

    #[test]
    fn errors() {
        assert!(Constraints::new("= abc").is_err());
        assert!(Constraints::new("BAR >= 1.2.3").is_err());
        assert_eq!(
            Constraints::new("").unwrap_err().to_string(),
            "improper constraint: "
        );
        assert_eq!(
            Version::parse("foo").unwrap_err().to_string(),
            "malformed version: foo"
        );
        assert_eq!(
            Version::parse("17.03.0-ce").unwrap().to_go_string(),
            "17.3.0-ce"
        );
    }
}
