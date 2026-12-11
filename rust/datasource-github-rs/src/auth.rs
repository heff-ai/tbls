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
//! gh's configuration (`config.yml` and `hosts.yml` in `GH_CONFIG_DIR`, `$XDG_CONFIG_HOME/gh`,
//! `%AppData%\GitHub CLI` on windows, or `~/.config/gh`; go-gh `config.Read`) is read as
//! go-gh's `yamlmap` sees it ([`crate::ghyaml`], full YAML: sequences, anchors and aliases,
//! flow collections, block scalars, tags, documents): `hosts.yml` is appended to
//! `config.yml` under `hosts`; `DefaultHost` is the only host listed there (when there is
//! exactly one), `TokenForHost` uses `hosts.<host>.oauth_token` before running `gh`. A file
//! that cannot be read (other than a missing one), invalid YAML or a root that is not a
//! mapping leaves go-gh without a configuration.
//!
//! No token while `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY` are both set: GitHub App
//! authentication ([`crate::app`]).

use crate::Error;
use crate::ghyaml::{self, Node};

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
    // strings.ToLower: Go's simple case mappings.
    let hostname = datasource_rs::gocase::to_lower(host);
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

/// Go `filepath.Join` of the running OS (lexical: `a/missing/../b` is `a/b` even when
/// `a/missing` does not exist); "" when all elements are empty.
fn filepath_join(elems: &[&str]) -> String {
    gosys::filepath::join(elems)
}

/// [`filepath_join`] (the name used for the configuration paths).
fn path_join(elems: &[&str]) -> String {
    filepath_join(elems)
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
    let c = env.get("AppData");
    if cfg!(windows) && !c.is_empty() {
        return filepath_join(&[&c, "GitHub CLI"]);
    }
    // os.UserHomeDir: $HOME (%USERPROFILE% on windows; "" on error: the path is then
    // relative).
    let home = if cfg!(windows) {
        env.get("USERPROFILE")
    } else {
        env.get("HOME")
    };
    filepath_join(&[&home, ".config", "gh"])
}

/// go-gh `config.Read(nil)`: `None` when it fails (a file it cannot read other than a missing
/// one, invalid YAML, or a root that is not a mapping: go-gh then has no configuration),
/// else the `config.yml` mapping with a non-empty `hosts.yml` appended under `hosts`.
fn read_gh_config(env: &dyn Env) -> Option<Node> {
    let dir = config_dir(env);
    let mut maps = Vec::new();
    for f in ["config.yml", "hosts.yml"] {
        let p = path_join(&[&dir, f]);
        let m = match env.read_file(&p) {
            Ok(data) => Some(ghyaml::unmarshal(&data).ok()?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        maps.push(m);
    }
    let hosts = maps.pop().flatten();
    let mut general = maps
        .pop()
        .flatten()
        .unwrap_or_else(|| Node::map(Vec::new()));
    if let Some(h) = hosts
        && !h.is_empty()
    {
        // generalMap.AddEntry("hosts", hostsMap): appended after any `hosts` of config.yml.
        general.content.push(Node::scalar("hosts"));
        general.content.push(h);
    }
    Some(general)
}

/// What `NewGithubClient` resolved: the token and the v3 and upload endpoints (no trailing
/// slash added yet), or (empty token) the GitHub App variables to authenticate with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    pub token: String,
    pub v3ep: String,
    pub v3upload: String,
    pub app: Option<AppEnv>,
}

/// `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID` and `GITHUB_APP_PRIVATE_KEY`.
#[derive(Clone, PartialEq, Eq)]
pub struct AppEnv {
    pub app_id: String,
    pub installation_id: String,
    pub private_key: String,
}

impl std::fmt::Debug for AppEnv {
    // The private key is a secret: never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppEnv")
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .finish_non_exhaustive()
    }
}

/// `factory.GetTokenAndEndpoints` followed by `NewGithubClient`'s credential check.
pub fn detect(env: &dyn Env) -> Result<Detected, Error> {
    // config.Read(nil), as auth.DefaultHost and auth.TokenForHost call it.
    let cfg = read_gh_config(env);
    // auth.DefaultHost
    let gh_host = env.get("GH_HOST");
    let host = if gh_host.is_empty() {
        let only = cfg.as_ref().and_then(|c| {
            let keys = c.find("hosts").map(Node::keys).unwrap_or_default();
            (keys.len() == 1).then(|| keys.first().map(|k| k.to_string()).unwrap_or_default())
        });
        only.unwrap_or_else(|| GITHUB.to_string())
    } else {
        gh_host
    };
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
        && let Some(c) = &cfg
    {
        // cfg.Get(["hosts", normalizedHost, "oauth_token"]): the node's Value.
        token = c
            .find("hosts")
            .and_then(|h| h.find(&normalized))
            .and_then(|h| h.find("oauth_token"))
            .map(|t| t.value.clone())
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
    let mut app = None;
    if token.is_empty() {
        if env.get("GITHUB_APP_ID").is_empty() || env.get("GITHUB_APP_PRIVATE_KEY").is_empty() {
            return Err(Error::Go("no credentials found".into()));
        }
        app = Some(AppEnv {
            app_id: env.get("GITHUB_APP_ID"),
            installation_id: env.get("GITHUB_APP_INSTALLATION_ID"),
            private_key: env.get("GITHUB_APP_PRIVATE_KEY"),
        });
    }
    Ok(Detected {
        token,
        v3ep,
        v3upload,
        app,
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
    // strings.TrimSpace(string(result)): unicode.IsSpace is Rust's White_Space. A token that
    // is not UTF-8 (never one gh prints) keeps its valid parts; its invalid bytes are sent as
    // U+FFFD in the Authorization header (Go would send them raw).
    Ok(String::from_utf8_lossy(&out).trim().to_string())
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
        // Both app variables: GitHub App authentication (formerly declined).
        let d = detect(&env(&[
            ("GITHUB_APP_ID", "1"),
            ("GITHUB_APP_PRIVATE_KEY", "k"),
        ]))
        .unwrap();
        assert!(d.token.is_empty());
        assert_eq!(d.app.unwrap().app_id, "1");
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
        // A gh configuration file go-gh cannot use (Fake files without content hold a
        // sequence: invalid format) is ignored; the environment token is used.
        let mut e = env(&[("GH_TOKEN", "x")]);
        e.1.push("/h/.config/gh/hosts.yml");
        assert_eq!(detect(&e).unwrap().token, "x");
        // filepath.Join cleans lexically: `missing/..` need not exist.
        let mut e = env(&[("GH_CONFIG_DIR", "/c/missing/..")]);
        e.0.insert("FILE:/c/hosts.yml", "ghe.io:\n  oauth_token: e\n");
        assert_eq!(detect(&e).unwrap().token, "e");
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
        // Formerly declined YAML (yaml.v3 semantics, checked against Go in ghyaml's corpus):
        // sequences elsewhere, anchors and aliases, flow mappings, tags, block scalars.
        for (hosts, want) in [
            ("base: &b\n  oauth_token: anchored\ngithub.com: *b\n", ""),
            ("x: &a v\ngithub.com:\n  oauth_token: *a\n", "a"),
            ("github.com: {oauth_token: flow}\n", "flow"),
            ("github.com:\n  oauth_token: !!str 123\n", "123"),
            ("github.com:\n  oauth_token: |\n    l1\n", "l1\n"),
            ("github.com:\n  oauth_token: ~\n", "~"),
            ("github.com:\n  users: [a, b]\n  oauth_token: t\n", "t"),
            ("github.com:\n  oauth_token: a\n  oauth_token: b\n", "a"),
        ] {
            let mut e = env(&[
                ("FILE:/h/.config/gh/hosts.yml", hosts),
                ("GH_HOST", "github.com"),
            ]);
            e.0.insert("GH_HOST_WANT", "github.com");
            let got = detect(&e).map(|d| d.token);
            if want.is_empty() {
                // An alias node has no content: no oauth_token, so no credentials.
                assert_eq!(
                    got,
                    Err(Error::Go("no credentials found".into())),
                    "{hosts:?}"
                );
            } else {
                assert_eq!(got.unwrap(), want, "{hosts:?}");
            }
        }
        // Invalid YAML or a root that is not a mapping: go-gh has no configuration.
        for bad in ["- a\n", "a: 'x\n", "github.com:\n  oauth_token: *missing\n"] {
            let e = env(&[("FILE:/h/.config/gh/hosts.yml", bad)]);
            assert_eq!(
                detect(&e).unwrap_err(),
                Error::Go("no credentials found".into()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn cleaning() {
        assert_eq!(filepath_join(&["a/b/../c", "d"]), "a/c/d");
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
