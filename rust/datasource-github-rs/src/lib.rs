//! tbls `datasource.AnalyzeGitHubContent`: the `github://owner/repo/path` datasource.
//!
//! ```go
//! splitted := strings.SplitN(strings.TrimPrefix(dsn.URL, "github://"), "/", 3)
//! c, err := factory.NewGithubClient(factory.OwnerRepo(splitted[0] + "/" + splitted[1]))
//! fsys, err := ghfs.New(splitted[0], splitted[1], ghfs.Client(c))
//! b, err := fsys.ReadFile(splitted[2])
//! json.NewDecoder(bytes.NewReader(b)).Decode(s); s.Repair()
//! ```
//!
//! - [`auth`]: go-gh's host and token resolution (`GH_HOST`, `GH_TOKEN`, `GITHUB_TOKEN`,
//!   `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) and go-github-client's endpoints
//!   (`https://<GH_HOST>/api/v3`, `GITHUB_API_URL`).
//! - [`client`]: go-github v90's request building, `Do`, rate-limit tracking and error texts
//!   on `crates/gohttp`.
//! - ghfs v1.6.0 (`New`, `ReadFile`, `readDataFromSHA`) is below: `GET /repos/{o}/{r}`,
//!   `GET /repos/{o}/{r}/branches/{default}` (any failure: an empty file system), `GET
//!   /repos/{o}/{r}/git/trees/{sha}?recursive=1`, `GET /repos/{o}/{r}/git/blobs/{sha}`.
//!
//! Where Go panics (a `null` tree or blob response), the crash is recorded with `godiag`
//! (first line, exit 2) and returned as `Error::Unsupported`; nothing falls back to Go.

use std::collections::HashMap;

pub use datasource_rs::Error;
use schema_rs::Schema;

mod app;
pub mod auth;
mod b64;
pub mod client;
mod ghyaml;
mod godecode;
mod gotime;
mod gotypes;

pub use auth::{Env, SystemEnv};
#[doc(hidden)]
pub use client::decode_probe;
use client::{Client, Decoded, from_http};
use godecode::Val;

pub type Result<T> = std::result::Result<T, Error>;

/// Go `datasource.AnalyzeGitHubContent` for `dsn.URL` = `url` (the caller has already done
/// `Analyze`'s `dsn.tls` checks), reading the process environment.
pub fn analyze_github_content(url: &str) -> Result<Schema> {
    analyze_github_content_env(url, &SystemEnv)
}

/// `url.Parse(s)` followed by `Path += "/"` when it lacks one; returns the URL.
fn parse_with_slash(s: &str) -> Result<gohttp::url::Url> {
    let mut u = gohttp::url::parse(s).map_err(from_http)?;
    if !u.path.ends_with('/') {
        u.path.push('/');
    }
    Ok(u)
}

/// go-github `parseURL` with `WithURLs`' wrapping.
fn with_urls_parse(s: &str, what: &str) -> Result<gohttp::url::Url> {
    if s.is_empty() {
        return Err(Error::Go(format!(
            "invalid {what} url: url cannot be empty"
        )));
    }
    parse_with_slash(s).map_err(|e| match e {
        Error::Go(m) => Error::Go(format!("invalid {what} url: invalid url: {m}")),
        u => u,
    })
}

/// [`analyze_github_content`] with an explicit environment.
pub fn analyze_github_content_env(url: &str, env: &dyn Env) -> Result<Schema> {
    let rest = url.strip_prefix("github://").unwrap_or(url);
    let parts: Vec<&str> = rest.splitn(3, '/').collect();
    let [owner, repo, path] = parts.as_slice() else {
        return Err(Error::Go(format!("invalid dsn: {url}")));
    };
    // factory.NewGithubClient
    let d = auth::detect(env)?;
    // No token: newHTTPClientUsingGitHubApp (any error: "no credentials found").
    let auth = match &d.app {
        None => client::Auth::Token(d.token.clone()),
        Some(a) => match app::new_app_auth(
            &a.app_id,
            &a.installation_id,
            &a.private_key,
            &d.v3ep,
            owner,
            repo,
        ) {
            Some(x) => client::Auth::App(std::sync::Arc::new(std::sync::Mutex::new(x))),
            None => return Err(Error::Go("no credentials found".into())),
        },
    };
    let base = parse_with_slash(&d.v3ep)?.string();
    let upload = parse_with_slash(&d.v3upload)?.string();
    let base = with_urls_parse(&base, "base")?;
    with_urls_parse(&upload, "upload")?;
    let tz = env.is_set("TZ").then(|| env.get("TZ"));
    let mut c = Client::new(auth, base, tz)?;
    let files = ghfs_new(&mut c, owner, repo)?;
    let data = read_file(&mut c, &files, owner, repo, path)?;
    Ok(Schema::load_json(&data)?)
}

/// The accept header of `Repositories.Get` (the four preview media types).
const ACCEPT_REPOSITORY: &str = "application/vnd.github.scarlet-witch-preview+json, application/vnd.github.mercy-preview+json, application/vnd.github.baptiste-preview+json, application/vnd.github.nebula-preview+json";

/// A `fstest.MapFile` ghfs stores per blob: `Data` (the SHA) and `Mode`.
pub(crate) struct MapFile {
    sha: String,
    mode: u64,
}

/// `fs.ModeDir`, `fs.ModeSymlink` and `fs.ModeType`.
const MODE_DIR: u64 = 1 << 31;
const MODE_SYMLINK: u64 = 1 << 27;
const MODE_TYPE: u64 =
    (1 << 31) | (1 << 27) | (1 << 26) | (1 << 25) | (1 << 24) | (1 << 21) | (1 << 19);

/// ghfs `New(owner, repo, Client(c))`: the blob paths of the default branch's tree as a
/// `fstest.MapFS` (an empty map when the branch could not be read).
fn ghfs_new(c: &mut Client, owner: &str, repo: &str) -> Result<HashMap<String, MapFile>> {
    // Repositories.Get
    let req = c.new_request(&format!("repos/{owner}/{repo}"), ACCEPT_REPOSITORY)?;
    let r = c.do_decode(req, gotypes::ROOT_REPOSITORY)?;
    let rty = godecode::elem(gotypes::ROOT_REPOSITORY);
    let branch = r
        .as_ref()
        .map(|v| v.field(rty, "default_branch").0.str().to_string())
        .unwrap_or_default();
    // Repositories.GetBranch(ctx, owner, repo, branch, 0); every error means "empty
    // repository" since the branch is the default one.
    let Some(sha) = get_branch_sha(c, owner, repo, &branch)? else {
        return Ok(HashMap::new());
    };
    // Git.GetTree(ctx, owner, repo, sha, true)
    let req = c.new_request(
        &format!("repos/{owner}/{repo}/git/trees/{sha}?recursive=1"),
        Client::accept_v3(),
    )?;
    let Some(t) = c.do_decode(req, gotypes::ROOT_TREE)? else {
        // `t.Entries` on a nil *Tree: Go panics (D7).
        return Err(Error::Unsupported(godiag::crash::nil_dereference()));
    };
    let tty = godecode::elem(gotypes::ROOT_TREE);
    let (entries, ety) = t.field(tty, "tree");
    let ety = godecode::slice_elem(ety);
    let mut files = HashMap::new();
    for e in entries.items() {
        if e.field(ety, "type").0.str() != "blob" {
            continue;
        }
        let mode = parse_uint_octal32(e.field(ety, "mode").0.str())?;
        files.insert(
            e.field(ety, "path").0.str().to_string(),
            MapFile {
                sha: e.field(ety, "sha").0.str().to_string(),
                mode,
            },
        );
    }
    Ok(files)
}

/// `fstest.MapFS.resolveSymlinks(name)` (Go 1.27.3): a symlink's target is its `Data` (here
/// the blob SHA), relative to the link's directory; an absolute target fails. A cycle makes
/// Go recurse until its stack limit (D7: `fatal error: stack overflow`, exit 2).
fn resolve_symlinks(
    files: &HashMap<String, MapFile>,
    name: &str,
    depth: usize,
) -> Result<Option<String>> {
    use datasource_rs::gopath;
    if depth > 100_000 {
        return Err(Error::Unsupported(godiag::crash::stack_overflow()));
    }
    let is_link = |f: &MapFile| f.mode & MODE_TYPE == MODE_SYMLINK;
    if let Some(f) = files.get(name).filter(|f| is_link(f)) {
        if f.sha.starts_with('/') {
            return Ok(None);
        }
        let next = gopath::join(&[&gopath::dir(name), &f.sha]);
        return resolve_symlinks(files, &next, depth + 1);
    }
    let mut i = 0;
    while i < name.len() {
        let rest = name.get(i..).unwrap_or_default();
        let dir_end = match rest.find('/') {
            None => name.len(),
            Some(j) => i + j,
        };
        let dir = name.get(..dir_end).unwrap_or_default();
        i = dir_end;
        if let Some(f) = files.get(dir).filter(|f| is_link(f)) {
            if f.sha.starts_with('/') {
                return Ok(None);
            }
            let next = format!(
                "{}{}",
                gopath::join(&[&gopath::dir(dir), &f.sha]),
                name.get(i..).unwrap_or_default()
            );
            return resolve_symlinks(files, &next, depth + 1);
        }
        i += 1;
    }
    Ok(valid_path(name).then(|| name.to_string()))
}

/// `GetBranch` and `b.GetCommit().GetSHA()`; `None` when it failed.
fn get_branch_sha(c: &Client, owner: &str, repo: &str, branch: &str) -> Result<Option<String>> {
    let u = format!(
        "repos/{owner}/{repo}/branches/{}",
        gohttp::url::path_escape(branch)
    );
    let req = match c.new_request(&u, Client::accept_v3()) {
        Ok(r) => r,
        Err(Error::Go(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let sent = match c.round_trip_decode(&req) {
        Ok(s) => s,
        Err(Error::Go(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    if sent.status_code != 200 {
        return Ok(None);
    }
    match client::decode_body(&sent.data, sent.read_err, gotypes::ROOT_BRANCH) {
        Ok(Decoded::Value(v)) => {
            let bty = godecode::elem(gotypes::ROOT_BRANCH);
            let sha = v.as_ref().map_or(String::new(), |b| {
                let (commit, cty) = b.field(bty, "commit");
                commit.field(cty, "sha").0.str().to_string()
            });
            Ok(Some(sha))
        }
        Ok(Decoded::Eof) | Err(Error::Go(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `strconv.ParseUint(s, 8, 32)` with Go's `*NumError` text.
fn parse_uint_octal32(s: &str) -> Result<u64> {
    let err = |what: &str| -> Result<u64> {
        let q = gohttp::url::goquote::go_quote(s).map_err(from_http)?;
        Err(Error::Go(format!("strconv.ParseUint: parsing {q}: {what}")))
    };
    if s.is_empty() {
        return err("invalid syntax");
    }
    const MAX: u64 = (1 << 32) - 1;
    const CUTOFF: u64 = u64::MAX / 8 + 1;
    let mut n: u64 = 0;
    for c in s.bytes() {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'z' | b'A'..=b'Z' => (c | 0x20) - b'a' + 10,
            _ => return err("invalid syntax"),
        };
        if d >= 8 {
            return err("invalid syntax");
        }
        if n >= CUTOFF {
            return err("value out of range");
        }
        n *= 8;
        let n1 = n + u64::from(d);
        if n1 > MAX {
            return err("value out of range");
        }
        n = n1;
    }
    Ok(n)
}

/// `fs.ValidPath`.
fn valid_path(name: &str) -> bool {
    if name == "." {
        return true;
    }
    name.split('/')
        .all(|e| !e.is_empty() && e != "." && e != "..")
}

/// ghfs `FS.ReadFile(name)`: `fstest.MapFS.Open` (symlinks followed; a directory, explicit
/// with `fs.ModeDir` or synthesized, and a missing file both end as `open <name>: file does
/// not exist`), the SHA read from the file's data, then `readDataFromSHA`.
fn read_file(
    c: &mut Client,
    files: &HashMap<String, MapFile>,
    owner: &str,
    repo: &str,
    name: &str,
) -> Result<Vec<u8>> {
    let not_exist = || Error::Go(format!("open {name}: file does not exist"));
    if !valid_path(name) {
        return Err(not_exist());
    }
    let Some(real) = resolve_symlinks(files, name, 0)? else {
        return Err(not_exist());
    };
    let sha = match files.get(&real) {
        Some(f) if f.mode & MODE_DIR == 0 => &f.sha,
        _ => return Err(not_exist()),
    };
    // Git.GetBlob
    let req = c.new_request(
        &format!("repos/{owner}/{repo}/git/blobs/{sha}"),
        Client::accept_v3(),
    )?;
    let Some(blob) = c.do_decode(req, gotypes::ROOT_BLOB)? else {
        // readDataFromSHA: `blob.GetEncoding()` is nil-safe ("") but `blob.Content` in the
        // `""` case dereferences the nil *Blob: Go panics (D7).
        return Err(Error::Unsupported(godiag::crash::nil_dereference()));
    };
    let bty = godecode::elem(gotypes::ROOT_BLOB);
    let encoding = blob.field(bty, "encoding").0.str().to_string();
    let content: &Val = blob.field(bty, "content").0;
    match encoding.as_str() {
        "base64" => {
            if content.is_nil() {
                return Err(Error::Go(
                    "malformed response: base64 encoding of null content".into(),
                ));
            }
            b64::std_decode(content.str().as_bytes()).map_err(Error::Go)
        }
        "" => Ok(content.str().as_bytes().to_vec()),
        other => Err(Error::Go(format!("unsupported content encoding: {other}"))),
    }
}

/// `base64.StdEncoding.DecodeString(s)` as `ok:<hex>` / `err:<text>` (the b64check corpus).
#[doc(hidden)]
pub fn base64_probe(s: &str) -> String {
    match b64::std_decode(s.as_bytes()) {
        Ok(b) => format!(
            "ok:{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        ),
        Err(e) => format!("err:{e}"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn octal_modes() {
        assert_eq!(parse_uint_octal32("100644").unwrap(), 0o100644);
        assert_eq!(
            parse_uint_octal32("37777777777").unwrap(),
            u64::from(u32::MAX)
        );
        assert_eq!(
            parse_uint_octal32("40000000000").unwrap_err(),
            Error::Go("strconv.ParseUint: parsing \"40000000000\": value out of range".into())
        );
        assert_eq!(
            parse_uint_octal32("").unwrap_err(),
            Error::Go("strconv.ParseUint: parsing \"\": invalid syntax".into())
        );
        assert_eq!(
            parse_uint_octal32("108").unwrap_err(),
            Error::Go("strconv.ParseUint: parsing \"108\": invalid syntax".into())
        );
    }

    #[test]
    fn paths() {
        assert!(valid_path("."));
        assert!(valid_path("a/b.json"));
        assert!(!valid_path("a//b"));
        assert!(!valid_path("/a"));
        assert!(!valid_path("a/"));
        assert!(!valid_path(""));
        assert!(!valid_path("a/./b"));
    }

    #[test]
    fn invalid_dsn() {
        assert_eq!(
            analyze_github_content_env("github://a/b", &SystemEnv).unwrap_err(),
            Error::Go("invalid dsn: github://a/b".into())
        );
    }
}
