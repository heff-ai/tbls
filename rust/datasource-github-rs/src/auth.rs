//! `github.com/cli/go-gh/v2/pkg/auth` (v2.12.2) and the endpoint/credential resolution of
//! `github.com/k1LoW/go-github-client/v90/factory` (v90.0.24) `NewGithubClient`.
//!
//! What is not reproduced declines ([`Error::Unsupported`]):
//! - a gh configuration file (`config.yml` / `hosts.yml` in `GH_CONFIG_DIR`,
//!   `$XDG_CONFIG_HOME/gh` or `~/.config/gh`): go-gh would read the default host and tokens
//!   from its YAML;
//! - no token in the environment while `GH_PATH` is set or a `gh` file is on `PATH`: go-gh
//!   would run `gh auth token --secure-storage --hostname <host>` (built-in features never
//!   run external programs here);
//! - no token while `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY` are both set: GitHub App
//!   authentication (ghinstallation JWTs, installation tokens) is not ported.

use crate::Error;

const GITHUB: &str = "github.com";
const LOCALHOST: &str = "github.localhost";
const TENANCY_HOST: &str = "ghe.com";
const DEFAULT_V3_ENDPOINT: &str = "https://api.github.com";
const DEFAULT_UPLOAD_ENDPOINT: &str = "https://uploads.github.com";

/// The process environment as Go's `os.Getenv` sees it (unset = "").
pub trait Env {
    fn get(&self, key: &str) -> String;
    /// Whether `key` is set at all (`syscall.Getenv`'s `ok`).
    fn is_set(&self, key: &str) -> bool;
    /// Whether a file or directory exists at `path` (`os.Open` would not fail with
    /// "no such file or directory").
    fn exists(&self, path: &str) -> bool;
    /// Whether `path` is a regular (non-directory) file.
    fn is_file(&self, path: &str) -> bool;
}

/// The real process environment and file system.
pub struct SystemEnv;

impl Env for SystemEnv {
    fn get(&self, key: &str) -> String {
        std::env::var_os(key)
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
    fn is_set(&self, key: &str) -> bool {
        std::env::var_os(key).is_some()
    }
    fn exists(&self, path: &str) -> bool {
        std::fs::metadata(path).is_ok()
    }
    fn is_file(&self, path: &str) -> bool {
        std::fs::metadata(path).is_ok_and(|m| !m.is_dir())
    }
}

/// go-gh `NormalizeHostname`.
pub fn normalize_hostname(host: &str) -> String {
    let hostname = host.to_lowercase();
    if hostname.ends_with(&format!(".{GITHUB}")) {
        return GITHUB.into();
    }
    if hostname.ends_with(&format!(".{LOCALHOST}")) {
        return LOCALHOST.into();
    }
    if let Some(before) = hostname.strip_suffix(&format!(".{TENANCY_HOST}")) {
        let idx = before.rfind('.').map_or(0, |i| i + 1);
        return format!("{}.{TENANCY_HOST}", before.get(idx..).unwrap_or_default());
    }
    hostname
}

fn is_tenancy(host: &str) -> bool {
    normalize_hostname(host).ends_with(&format!(".{TENANCY_HOST}"))
}

/// Go `filepath.Join` (Unix): the non-empty elements joined with `/`, then `Clean`ed
/// (lexically: `a/missing/../b` is `a/b` even when `a/missing` does not exist); "" when all
/// are empty.
fn filepath_join(elems: &[&str]) -> String {
    let parts: Vec<&str> = elems.iter().copied().filter(|e| !e.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    clean(&parts.join("/"))
}

/// Go `path.Clean` (`filepath.Clean` on Unix).
fn clean(path: &str) -> String {
    let p = path.as_bytes();
    if p.is_empty() {
        return ".".into();
    }
    let n = p.len();
    let rooted = p.first() == Some(&b'/');
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0usize, 0usize);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    let at = |i: usize| p.get(i).copied();
    while r < n {
        if at(r) == Some(b'/') || (at(r) == Some(b'.') && matches!(at(r + 1), None | Some(b'/'))) {
            r += 1;
        } else if at(r) == Some(b'.')
            && at(r + 1) == Some(b'.')
            && matches!(at(r + 2), None | Some(b'/'))
        {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out.get(w) != Some(&b'/') {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while let Some(c) = at(r) {
                if c == b'/' {
                    break;
                }
                out.push(c);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return ".".into();
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// go-gh `config.ConfigDir()`.
fn config_dir(env: &dyn Env) -> String {
    let a = env.get("GH_CONFIG_DIR");
    if !a.is_empty() {
        return a;
    }
    let b = env.get("XDG_CONFIG_HOME");
    if !b.is_empty() {
        return filepath_join(&[&b, "gh"]);
    }
    // os.UserHomeDir: $HOME ("" on error: the path is then relative).
    filepath_join(&[&env.get("HOME"), ".config", "gh"])
}

/// Go's `strings.ToLower` differs from Rust's `to_lowercase` only for a few non-ASCII
/// runes; hosts with non-ASCII letters decline.
fn check_host(host: &str) -> Result<(), Error> {
    if host.is_ascii() {
        Ok(())
    } else {
        Err(Error::Unsupported(format!(
            "GH_HOST {host:?} is not ASCII (strings.ToLower's Unicode tables)"
        )))
    }
}

/// What `NewGithubClient` resolved: the token and the v3 and upload endpoints (no trailing
/// slash added yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    pub token: String,
    pub v3ep: String,
    pub v3upload: String,
}

/// `factory.GetTokenAndEndpoints` followed by `NewGithubClient`'s credential check.
pub fn detect(env: &dyn Env) -> Result<Detected, Error> {
    // config.Read: a configuration file decides the default host and tokens.
    let dir = config_dir(env);
    for f in ["config.yml", "hosts.yml"] {
        let p = filepath_join(&[&dir, f]);
        if env.exists(&p) {
            return Err(Error::Unsupported(format!(
                "gh configuration file {p} (go-gh's YAML config is not ported)"
            )));
        }
    }
    // auth.DefaultHost
    let gh_host = env.get("GH_HOST");
    let host = if gh_host.is_empty() {
        GITHUB.to_string()
    } else {
        gh_host
    };
    check_host(&host)?;
    // auth.TokenForHost
    let normalized = normalize_hostname(&host);
    let keys = if normalized == GITHUB || is_tenancy(&normalized) || normalized == LOCALHOST {
        ["GH_TOKEN", "GITHUB_TOKEN"]
    } else {
        ["GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"]
    };
    let mut token = String::new();
    for k in keys {
        let v = env.get(k);
        if !v.is_empty() {
            token = v;
            break;
        }
    }
    if token.is_empty() {
        if !env.get("GH_PATH").is_empty() {
            return Err(Error::Unsupported(
                "GH_PATH is set and no token: go-gh runs `gh auth token`".into(),
            ));
        }
        if let Some(p) = look_path_gh(env) {
            return Err(Error::Unsupported(format!(
                "no token and {p} exists: go-gh runs `gh auth token`"
            )));
        }
    }
    // GetAllDetected: the endpoints.
    let mut v3ep = DEFAULT_V3_ENDPOINT.to_string();
    let mut v3upload = DEFAULT_UPLOAD_ENDPOINT.to_string();
    if host != GITHUB {
        v3ep = format!("https://{host}/api/v3");
        v3upload = format!("https://{host}/api/uploads");
    } else {
        let api = env.get("GITHUB_API_URL");
        if !api.is_empty() {
            v3ep = api;
            if let Ok(ep) = gohttp::url::parse(&v3ep)
                && !ep.host.is_empty()
                && !ep.host.contains(GITHUB)
            {
                v3upload = format!("https://{}/api/uploads", ep.host);
            }
        }
    }
    // NewGithubClient: no token -> GitHub App credentials, else "no credentials found".
    if token.is_empty() {
        if env.get("GITHUB_APP_ID").is_empty() || env.get("GITHUB_APP_PRIVATE_KEY").is_empty() {
            return Err(Error::Go("no credentials found".into()));
        }
        return Err(Error::Unsupported(
            "GitHub App authentication (GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY) is not ported"
                .into(),
        ));
    }
    Ok(Detected {
        token,
        v3ep,
        v3upload,
    })
}

/// `exec.LookPath("gh")`, conservatively: any non-directory `gh` in a `PATH` entry (Go would
/// run it if executable; a non-executable one also declines). `filepath.SplitList("")` is
/// empty; candidates are `filepath.Join(dir, "gh")` (lexically cleaned).
fn look_path_gh(env: &dyn Env) -> Option<String> {
    let path = env.get("PATH");
    if path.is_empty() {
        return None;
    }
    for dir in path.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let p = filepath_join(&[dir, "gh"]);
        if env.is_file(&p) {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake(HashMap<&'static str, &'static str>, Vec<&'static str>);

    impl Env for Fake {
        fn get(&self, key: &str) -> String {
            self.0.get(key).map(|s| s.to_string()).unwrap_or_default()
        }
        fn is_set(&self, key: &str) -> bool {
            self.0.contains_key(key)
        }
        fn exists(&self, path: &str) -> bool {
            self.1.contains(&path)
        }
        fn is_file(&self, path: &str) -> bool {
            self.1.contains(&path)
        }
    }

    fn env(kv: &[(&'static str, &'static str)]) -> Fake {
        let mut m: HashMap<&'static str, &'static str> = kv.iter().copied().collect();
        m.entry("HOME").or_insert("/h");
        m.entry("PATH").or_insert("/bin");
        Fake(m, Vec::new())
    }

    #[test]
    fn precedence() {
        let d = detect(&env(&[("GH_TOKEN", "a"), ("GITHUB_TOKEN", "b")])).unwrap();
        assert_eq!(d.token, "a");
        assert_eq!(d.v3ep, "https://api.github.com");
        let d = detect(&env(&[("GITHUB_TOKEN", "b"), ("GH_ENTERPRISE_TOKEN", "e")])).unwrap();
        assert_eq!(d.token, "b");
        let d = detect(&env(&[
            ("GH_HOST", "ghe.example.com"),
            ("GH_TOKEN", "a"),
            ("GITHUB_ENTERPRISE_TOKEN", "e2"),
        ]))
        .unwrap();
        assert_eq!(d.token, "e2");
        assert_eq!(d.v3ep, "https://ghe.example.com/api/v3");
        assert_eq!(d.v3upload, "https://ghe.example.com/api/uploads");
        let d = detect(&env(&[("GH_HOST", "foo.ghe.com"), ("GH_TOKEN", "a")])).unwrap();
        assert_eq!(d.token, "a");
        assert_eq!(d.v3ep, "https://foo.ghe.com/api/v3");
        let d = detect(&env(&[
            ("GITHUB_API_URL", "http://127.0.0.1:1/x"),
            ("GITHUB_TOKEN", "t"),
        ]))
        .unwrap();
        assert_eq!(d.v3upload, "https://127.0.0.1:1/api/uploads");
        assert_eq!(
            detect(&env(&[])).unwrap_err(),
            Error::Go("no credentials found".into())
        );
        assert_eq!(
            detect(&env(&[("GITHUB_APP_ID", "1")])).unwrap_err(),
            Error::Go("no credentials found".into())
        );
        assert!(
            detect(&env(&[
                ("GITHUB_APP_ID", "1"),
                ("GITHUB_APP_PRIVATE_KEY", "k")
            ]))
            .unwrap_err()
            .is_unsupported()
        );
        let mut e = env(&[]);
        e.1.push("/bin/gh");
        assert!(detect(&e).unwrap_err().is_unsupported());
        let mut e = env(&[("GH_TOKEN", "x")]);
        e.1.push("/h/.config/gh/hosts.yml");
        assert!(detect(&e).unwrap_err().is_unsupported());
        // filepath.Join cleans lexically: `missing/..` need not exist.
        let mut e = env(&[("GH_TOKEN", "x"), ("GH_CONFIG_DIR", "/c/missing/..")]);
        e.1.push("/c/hosts.yml");
        assert!(detect(&e).unwrap_err().is_unsupported());
        let mut e = env(&[("GH_TOKEN", "x"), ("XDG_CONFIG_HOME", "/x/missing/../")]);
        e.1.push("/x/gh/config.yml");
        assert!(detect(&e).unwrap_err().is_unsupported());
        let mut e = env(&[("PATH", "/p/missing/..")]);
        e.1.push("/p/gh");
        assert!(detect(&e).unwrap_err().is_unsupported());
        // filepath.SplitList("") is empty: no "./gh" lookup.
        let mut e = env(&[("PATH", "")]);
        e.1.push("gh");
        assert_eq!(
            detect(&e).unwrap_err(),
            Error::Go("no credentials found".into())
        );
    }

    #[test]
    fn cleaning() {
        for (i, o) in [
            ("", "."),
            ("a/b/../c", "a/c"),
            ("/../a", "/a"),
            ("../../a/..", "../.."),
            ("a//b/./c/", "a/b/c"),
            ("/", "/"),
            ("a/..", "."),
            ("/a/b/../../..", "/"),
            ("x/../../y", "../y"),
        ] {
            assert_eq!(clean(i), o, "{i}");
        }
        assert_eq!(filepath_join(&["", ".config", "gh"]), ".config/gh");
        assert_eq!(filepath_join(&["", ""]), "");
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_hostname("API.GitHub.com"), "github.com");
        assert_eq!(normalize_hostname("a.b.ghe.com"), "b.ghe.com");
        assert_eq!(normalize_hostname("x.github.localhost"), "github.localhost");
        assert_eq!(normalize_hostname("Example.org"), "example.org");
    }
}
