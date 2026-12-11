//! `github.com/cli/go-gh/v2/pkg/auth` (v2.12.2) and the endpoint/credential resolution of
//! `github.com/k1LoW/go-github-client/v90/factory` (v90.0.24) `NewGithubClient`.
//!
//! No token in the environment: as go-gh's `TokenForHost`, `GH_PATH` (or `gh` found on
//! `PATH` by `safeexec.LookPath`) is run as `gh auth token --secure-storage --hostname <host>`
//! (`exec.Command(...).Output()`: stdin `/dev/null`, stderr captured and dropped, the
//! environment inherited, no timeout) and its stdout, `strings.TrimSpace`d, is the token; any
//! failure (lookup, start, non-zero exit) means no token. This is the user's own GitHub CLI
//! (ADR-020 item 5): the token is only read from its stdout, never logged or written.
//!
//! gh's configuration (`config.yml` and `hosts.yml` in `GH_CONFIG_DIR`, `$XDG_CONFIG_HOME/gh`
//! or `~/.config/gh`, go-gh `config.Read`) is read as go-gh's `yamlmap` sees it: `hosts.yml`
//! is appended to `config.yml` under `hosts`; `DefaultHost` is the only host listed there (when
//! there is exactly one), `TokenForHost` uses `hosts.<host>.oauth_token` before running `gh`. A
//! file that cannot be read (other than a missing one) leaves go-gh without a configuration.
//! The YAML is parsed by [`parse_gh_yaml`], which accepts exactly the block-mapping subset gh
//! writes (comments, plain, single- and double-quoted scalars without escapes, empty values,
//! nested mappings) and declines anything else (sequences, flow collections, anchors, tags,
//! multi-line scalars, escapes, tabs, CR, non-ASCII, duplicate keys, documents markers).
//!
//! What is not reproduced declines ([`Error::Unsupported`]):
//! - a gh configuration file outside that subset;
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
    /// `os.ReadFile(path)` (go-gh's `readFile`).
    fn read_file(&self, path: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }
    /// `safeexec.LookPath(file)` with this environment's `PATH` (`None` = not found).
    fn look_path(&self, file: &str) -> Option<String> {
        goexec::safeexec_look_path(file, &self.get("PATH"))
    }
    /// `exec.Command(name, args...).Output()`: `Ok(Some(stdout))` when the program exits with
    /// status 0, `Ok(None)` for any error Go returns (lookup, start, exit status).
    fn command_output(&self, name: &str, args: &[&str]) -> Result<Option<Vec<u8>>, Error> {
        command_output(name, args, &self.get("PATH"))
    }
}

/// The system [`Env::command_output`].
fn command_output(name: &str, args: &[&str], path_env: &str) -> Result<Option<Vec<u8>>, Error> {
    let path = match goexec::command_path(name, path_env) {
        Ok(p) => p,
        Err(goexec::Error::Go(_)) => return Ok(None),
        Err(goexec::Error::Unsupported(u)) => return Err(Error::Unsupported(u)),
    };
    let mut argv = vec![name.as_bytes().to_vec()];
    argv.extend(args.iter().map(|a| a.as_bytes().to_vec()));
    let env = goexec::go_environ(&goexec::startup_environ(), &[]);
    let spec = goexec::Spec {
        path: path.as_bytes(),
        argv: &argv,
        env: &env,
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Capture,
        timeout: None,
    };
    match goexec::run_spec(&spec) {
        Ok(f) if f.wait_error().is_none() => Ok(Some(f.stdout)),
        Ok(_) | Err(goexec::StartError::Go(_) | goexec::StartError::Errno(_)) => Ok(None),
        Err(goexec::StartError::Unsupported(u)) => Err(Error::Unsupported(u)),
    }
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

/// A node of go-gh's `yamlmap` as the auth code reads it: a scalar's `Value` (a null value is
/// ""), or a mapping's entries in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhNode {
    Scalar(String),
    Map(Vec<(String, GhNode)>),
}

impl GhNode {
    /// `Map.FindEntry(key)`: the value of the first entry with that key.
    fn find(&self, key: &str) -> Option<&GhNode> {
        match self {
            GhNode::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            GhNode::Scalar(_) => None,
        }
    }
    /// `Map.Keys()`.
    fn keys(&self) -> Vec<&str> {
        match self {
            GhNode::Map(m) => m.iter().map(|(k, _)| k.as_str()).collect(),
            GhNode::Scalar(_) => Vec::new(),
        }
    }
    /// `Node.Value`: "" for a mapping.
    fn value(&self) -> &str {
        match self {
            GhNode::Scalar(v) => v,
            GhNode::Map(_) => "",
        }
    }
}

/// The YAML indicator characters a plain scalar may not start with.
const INDICATORS: &[u8] = b"-?:,[]{}#&*!|>'\"%@`";

/// One scalar (a key or a value) of the subset: its `Value`, and what follows it on the line.
fn scalar_text(s: &str) -> Result<(String, &str), String> {
    let decline = |why: &str| Err(format!("{why} in {s:?}"));
    let bytes = s.as_bytes();
    match bytes.first() {
        Some(b'\'') => {
            let mut out = String::new();
            let mut i = 1;
            loop {
                match bytes.get(i) {
                    None => return decline("a multi-line single-quoted scalar"),
                    Some(b'\'') if bytes.get(i + 1) == Some(&b'\'') => {
                        out.push('\'');
                        i += 2;
                    }
                    Some(b'\'') => return Ok((out, s.get(i + 1..).unwrap_or_default())),
                    Some(&c) => {
                        out.push(char::from(c));
                        i += 1;
                    }
                }
            }
        }
        Some(b'"') => {
            let rest = s.get(1..).unwrap_or_default();
            let Some(end) = rest.find(['"', '\\']) else {
                return decline("a multi-line double-quoted scalar");
            };
            if rest.as_bytes().get(end) == Some(&b'\\') {
                return decline("an escape sequence");
            }
            Ok((
                rest.get(..end).unwrap_or_default().to_string(),
                rest.get(end + 1..).unwrap_or_default(),
            ))
        }
        Some(c) if INDICATORS.contains(c) => decline("a YAML indicator"),
        None => Ok((String::new(), "")),
        Some(_) => {
            // Plain: up to a comment (" #"); a ": " or a final ':' would be YAML errors or
            // mapping keys here.
            let end = s.find(" #").unwrap_or(s.len());
            let v = s.get(..end).unwrap_or_default().trim_end_matches(' ');
            if v.contains(": ") || v.ends_with(':') {
                return decline("a colon");
            }
            Ok((v.to_string(), s.get(end..).unwrap_or_default()))
        }
    }
}

/// A content line: indentation, key, and the value (`None`: empty or a nested mapping).
type Line = (usize, String, Option<String>);

fn parse_line(line: &str) -> Result<Option<Line>, String> {
    if line.bytes().any(|b| !(b' '..0x7f).contains(&b)) {
        return Err("a tab, CR, control or non-ASCII character".into());
    }
    let indent = line.len() - line.trim_start_matches(' ').len();
    let rest = line.get(indent..).unwrap_or_default();
    if rest.is_empty() || rest.starts_with('#') {
        return Ok(None);
    }
    if rest.starts_with("---") || rest.starts_with("...") {
        return Err("a document marker".into());
    }
    // The key ends at the first ':' followed by a space or the end of the line.
    let rb = rest.as_bytes();
    let Some(colon) = (0..rb.len())
        .find(|&i| rb.get(i) == Some(&b':') && matches!(rb.get(i + 1), None | Some(b' ')))
    else {
        return Err(format!("a line that is not a mapping entry: {rest:?}"));
    };
    let key = rest.get(..colon).unwrap_or_default();
    if key.is_empty()
        || key.ends_with(' ')
        || key.contains(" #")
        || key
            .as_bytes()
            .first()
            .is_some_and(|c| INDICATORS.contains(c))
    {
        return Err(format!("an unsupported key {key:?}"));
    }
    let after = rest
        .get(colon + 1..)
        .unwrap_or_default()
        .trim_start_matches(' ');
    if after.is_empty() || after.starts_with('#') {
        return Ok(Some((indent, key.to_string(), None)));
    }
    let (v, tail) = scalar_text(after)?;
    // After the scalar: nothing, or a comment separated from it by a space.
    let comment = tail.trim_start_matches(' ');
    if !comment.is_empty() && !(comment.starts_with('#') && tail.starts_with(' ')) {
        return Err(format!("text after a scalar: {tail:?}"));
    }
    Ok(Some((indent, key.to_string(), Some(v))))
}

fn parse_block(
    lines: &[Line],
    pos: &mut usize,
    indent: usize,
) -> Result<Vec<(String, GhNode)>, String> {
    let mut out: Vec<(String, GhNode)> = Vec::new();
    while let Some((ind, key, val)) = lines.get(*pos) {
        if *ind < indent {
            break;
        }
        if *ind > indent {
            return Err("an unexpected indentation".into());
        }
        *pos += 1;
        if out.iter().any(|(k, _)| k == key) {
            return Err(format!("a duplicate key {key:?}"));
        }
        let next = lines.get(*pos).map(|l| l.0);
        let node = match val {
            Some(v) => {
                if next.is_some_and(|n| n > *ind) {
                    return Err("a multi-line scalar or a nested value after a scalar".into());
                }
                GhNode::Scalar(v.clone())
            }
            None => match next {
                Some(n) if n > *ind => GhNode::Map(parse_block(lines, pos, n)?),
                _ => GhNode::Scalar(String::new()),
            },
        };
        out.push((key.clone(), node));
    }
    Ok(out)
}

/// `yamlmap.Unmarshal` for the subset gh writes: the top-level mapping's entries, or the
/// reason the file is outside the subset (the caller declines).
pub fn parse_gh_yaml(data: &[u8]) -> Result<Vec<(String, GhNode)>, String> {
    let text = std::str::from_utf8(data).map_err(|_| "non-UTF-8 text".to_string())?;
    if text.starts_with('\u{feff}') {
        return Err("a byte order mark".into());
    }
    let mut lines = Vec::new();
    for l in text.split('\n') {
        if let Some(line) = parse_line(l)? {
            lines.push(line);
        }
    }
    let Some(first) = lines.first() else {
        return Ok(Vec::new());
    };
    let mut pos = 0;
    let root = parse_block(&lines, &mut pos, first.0)?;
    if pos != lines.len() {
        return Err("an unexpected indentation".into());
    }
    Ok(root)
}

/// go-gh `config.Read(nil)`: `Ok(None)` when go-gh has no configuration (a file it cannot
/// read), else the `config.yml` mapping with `hosts.yml` appended under `hosts`.
fn read_gh_config(env: &dyn Env) -> Result<Option<GhNode>, Error> {
    let dir = config_dir(env);
    let mut maps = Vec::new();
    for f in ["config.yml", "hosts.yml"] {
        let p = filepath_join(&[&dir, f]);
        let entries = match env.read_file(&p) {
            Ok(data) => parse_gh_yaml(&data).map_err(|why| {
                Error::Unsupported(format!(
                    "gh configuration file {p}: {why} (outside the YAML subset gh writes)"
                ))
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Ok(None),
        };
        maps.push(entries);
    }
    let hosts = maps.pop().unwrap_or_default();
    let mut general = maps.pop().unwrap_or_default();
    if !hosts.is_empty() {
        general.push(("hosts".to_string(), GhNode::Map(hosts)));
    }
    Ok(Some(GhNode::Map(general)))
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
    // config.Read (once): read only when its answer can matter (no GH_HOST, or no token in
    // the environment), so that a file outside the parsed subset declines only then.
    let mut cfg: Option<Option<GhNode>> = None;
    let mut config = |env: &dyn Env| -> Result<Option<GhNode>, Error> {
        if cfg.is_none() {
            cfg = Some(read_gh_config(env)?);
        }
        Ok(cfg.clone().flatten())
    };
    // auth.DefaultHost
    let gh_host = env.get("GH_HOST");
    let host = if gh_host.is_empty() {
        let only = config(env)?.and_then(|c| {
            let keys = c.find("hosts").map(GhNode::keys).unwrap_or_default();
            (keys.len() == 1).then(|| keys.first().map(|k| k.to_string()).unwrap_or_default())
        });
        only.unwrap_or_else(|| GITHUB.to_string())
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
    if token.is_empty()
        && let Some(c) = config(env)?
    {
        // cfg.Get(["hosts", normalizedHost, "oauth_token"])
        token = c
            .find("hosts")
            .and_then(|h| h.find(&normalized))
            .and_then(|h| h.find("oauth_token"))
            .map(|t| t.value().to_string())
            .unwrap_or_default();
    }
    if token.is_empty() {
        token = token_from_gh(env, &host)?;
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

/// go-gh `TokenForHost`'s last step: `GH_PATH`, else `safeexec.LookPath("gh")`, run as
/// `tokenFromGh` does (`gh auth token --secure-storage --hostname <host>`); "" when there is
/// no program or it fails.
fn token_from_gh(env: &dyn Env, host: &str) -> Result<String, Error> {
    let mut gh = env.get("GH_PATH");
    if gh.is_empty() {
        gh = env.look_path("gh").unwrap_or_default();
    }
    if gh.is_empty() {
        return Ok(String::new());
    }
    let args = ["auth", "token", "--secure-storage", "--hostname", host];
    let Some(out) = env.command_output(&gh, &args)? else {
        return Ok(String::new());
    };
    // strings.TrimSpace(string(result)): unicode.IsSpace is Rust's White_Space.
    let out = String::from_utf8(out)
        .map_err(|_| Error::Unsupported("`gh auth token` printed a non-UTF-8 token".into()))?;
    Ok(out.trim().to_string())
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
        fn read_file(&self, path: &str) -> std::io::Result<Vec<u8>> {
            if let Some(c) = self.0.get(format!("FILE:{path}").as_str()) {
                return Ok(c.as_bytes().to_vec());
            }
            if self.1.contains(&path) {
                return Ok(b"- a sequence\n".to_vec());
            }
            Err(std::io::ErrorKind::NotFound.into())
        }
        fn look_path(&self, file: &str) -> Option<String> {
            // filepath.SplitList("") is empty; an empty entry is ".".
            let path = self.get("PATH");
            if path.is_empty() {
                return None;
            }
            path.split(':').find_map(|d| {
                let p = filepath_join(&[if d.is_empty() { "." } else { d }, file]);
                self.1.contains(&p.as_str()).then_some(p)
            })
        }
        fn command_output(&self, name: &str, args: &[&str]) -> Result<Option<Vec<u8>>, Error> {
            assert_eq!(
                args,
                [
                    "auth",
                    "token",
                    "--secure-storage",
                    "--hostname",
                    &self.get("GH_HOST_WANT")
                ]
            );
            Ok(match name {
                "/bin/gh" | "/p/gh" | "/custom/gh" => Some(b" \tgho_fromgh\n\n".to_vec()),
                "/empty/gh" => Some(b" \n".to_vec()),
                _ => None,
            })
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
        let mut e = env(&[("GH_HOST_WANT", "github.com")]);
        e.1.push("/bin/gh");
        assert_eq!(detect(&e).unwrap().token, "gho_fromgh");
        let e = env(&[
            ("GH_PATH", "/custom/gh"),
            ("GH_HOST", "x.io"),
            ("GH_HOST_WANT", "x.io"),
        ]);
        assert_eq!(detect(&e).unwrap().token, "gho_fromgh");
        for p in ["/empty/gh", "/failing/gh"] {
            let e = env(&[("GH_PATH", p), ("GH_HOST_WANT", "github.com")]);
            assert_eq!(
                detect(&e).unwrap_err(),
                Error::Go("no credentials found".into())
            );
        }
        // A gh configuration file outside the parsed YAML subset declines (Fake files
        // without content hold a sequence).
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
        // ... but not when GH_HOST and an environment token make it irrelevant.
        let mut e = env(&[("GH_TOKEN", "x"), ("GH_HOST", "github.com")]);
        e.1.push("/h/.config/gh/hosts.yml");
        assert_eq!(detect(&e).unwrap().token, "x");
        let mut e = env(&[("PATH", "/p/missing/.."), ("GH_HOST_WANT", "github.com")]);
        e.1.push("/p/gh");
        assert_eq!(detect(&e).unwrap().token, "gho_fromgh");
        // filepath.SplitList("") is empty: no "./gh" lookup.
        let mut e = env(&[("PATH", "")]);
        e.1.push("gh");
        assert_eq!(
            detect(&e).unwrap_err(),
            Error::Go("no credentials found".into())
        );
    }

    #[test]
    fn gh_config() {
        let hosts = "github.com:\n    users:\n        octocat:\n            oauth_token: gho_user\n    git_protocol: https\n    user: octocat\n    oauth_token: gho_cfg # c\n";
        let e = env(&[("FILE:/h/.config/gh/hosts.yml", hosts)]);
        assert_eq!(detect(&e).unwrap().token, "gho_cfg");
        // Secure storage: no oauth_token, gh is asked.
        let mut e = env(&[
            (
                "FILE:/h/.config/gh/hosts.yml",
                "github.com:\n    user: octocat\n",
            ),
            ("GH_HOST_WANT", "github.com"),
        ]);
        e.1.push("/bin/gh");
        assert_eq!(detect(&e).unwrap().token, "gho_fromgh");
        // The only host listed is the default host.
        let e = env(&[(
            "FILE:/h/.config/gh/hosts.yml",
            "ghe.example.com:\n    oauth_token: 'e''t'\n",
        )]);
        let d = detect(&e).unwrap();
        assert_eq!(
            (d.token.as_str(), d.v3ep.as_str()),
            ("e't", "https://ghe.example.com/api/v3")
        );
        // config.yml's own `hosts` comes first.
        let e = env(&[
            (
                "FILE:/h/.config/gh/config.yml",
                "# c\nversion: \"1\"\nhosts:\n  github.com:\n    oauth_token: first\n",
            ),
            (
                "FILE:/h/.config/gh/hosts.yml",
                "github.com:\n    oauth_token: second\n",
            ),
        ]);
        assert_eq!(detect(&e).unwrap().token, "first");
        assert_eq!(
            parse_gh_yaml(b"a:\n  b: c d  # x\n  e:\n\n# z\nf: 'g'\n").unwrap(),
            vec![
                (
                    "a".to_string(),
                    GhNode::Map(vec![
                        ("b".into(), GhNode::Scalar("c d".into())),
                        ("e".into(), GhNode::Scalar(String::new())),
                    ])
                ),
                ("f".into(), GhNode::Scalar("g".into())),
            ]
        );
        assert_eq!(
            parse_gh_yaml(b"localhost:8443:\n    oauth_token: a#b\n").unwrap(),
            vec![(
                "localhost:8443".to_string(),
                GhNode::Map(vec![("oauth_token".into(), GhNode::Scalar("a#b".into()))])
            )]
        );
        assert_eq!(parse_gh_yaml(b"").unwrap(), vec![]);
        assert_eq!(parse_gh_yaml(b"# only\n\n").unwrap(), vec![]);
        for bad in [
            "- a\n",
            "a: [1]\n",
            "a: &x 1\n",
            "a: !!str 1\n",
            "a: \"x\\ny\"\n",
            "a: b\n  c\n",
            "a:\n    b: 1\n  c: 2\n",
            "a: 1\na: 2\n",
            "a:\tb\n",
            "a: b\r\n",
            "---\na: 1\n",
            "a: b: c\n",
            "a: 'x\n",
            "a: 'x'y\n",
            "a: 'x'#y\n",
            "\u{e9}: 1\n",
            "ab\n",
            "  a: 1\nb: 2\n",
            "a: |\n  x\n",
        ] {
            assert!(parse_gh_yaml(bad.as_bytes()).is_err(), "{bad:?}");
        }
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
