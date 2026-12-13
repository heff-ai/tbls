//! gosnowflake's credential cache on Linux (`secure_storage_manager.go`,
//! `secure_storage_manager_linux.go`, `os_specific_posix.go`): the MFA token, the ID token
//! and the OAuth access token in `credential_cache_v2.json` under
//! `$SF_TEMPORARY_CREDENTIAL_CACHE_DIR`, `$XDG_CACHE_HOME/snowflake` or
//! `$HOME/.cache/snowflake`, guarded by an `flock` on `<file>.lck`, with Go's owner and
//! permission checks. Every failure is a warning or debug line in Go (not printed at
//! tbls' `error` level) and leaves the cache unused, as here.
//!
//! On macOS and Windows gosnowflake keeps these tokens in the OS keychain (99designs/keyring):
//! [`crate::keyring`]. [`storage`] is gosnowflake's `credentialsStorage` for the platform.

// The file cache is only used on Linux; elsewhere its helpers are compiled but idle.
#![cfg_attr(not(unix), allow(dead_code))]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use gojsonc::{Kind, Node};

use crate::config::Config;
use crate::errors::{Result, internal};

/// `tokenType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    IdToken,
    MfaToken,
    OauthAccessToken,
    OauthRefreshToken,
}

impl TokenType {
    fn as_str(self) -> &'static str {
        match self {
            TokenType::IdToken => "IdToken",
            TokenType::MfaToken => "MfaToken",
            TokenType::OauthAccessToken => "OauthAccessToken",
            TokenType::OauthRefreshToken => "OauthRefreshToken",
        }
    }
}

/// `hostUserTokenSpec` / `oauthTokenSpec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    HostUser {
        tt: TokenType,
        snowflake: String,
        username: String,
    },
    OAuth {
        tt: TokenType,
        idp: String,
        snowflake: String,
        username: String,
        role: String,
    },
}

/// gosnowflake's `secureStorageManager` operations (failures are debug lines in Go: they
/// leave the cache unused).
pub trait Store {
    /// `getCredential` ("" when absent).
    fn get(&self, spec: &Spec) -> Result<String>;
    /// `setCredential` (an empty value is not stored).
    fn set(&self, spec: &Spec, value: &str) -> Result<()>;
    /// `deleteCredential`.
    fn delete(&self, spec: &Spec) -> Result<()>;
}

/// `credentialsStorage`: the file cache on Linux (`None`, the no-op manager, when no cache
/// directory is usable), the OS keychain on macOS and Windows, nothing elsewhere.
pub fn storage() -> Option<Box<dyn Store>> {
    #[cfg(target_os = "linux")]
    {
        LINUX_STORAGE.clone().map(|c| Box::new(c) as Box<dyn Store>)
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        Some(Box::new(crate::keyring::os_keyring()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// gosnowflake's package-level `credentialsStorage = newSecureStorageManager()`: computed
/// once, when the driver package initializes (Go creates the cache directory, e.g.
/// `$HOME/.cache/snowflake`, at that point even for runs that never cache a token). Its
/// debug lines are written at the init-time level `error`, so they never show.
#[cfg(target_os = "linux")]
static LINUX_STORAGE: std::sync::LazyLock<Option<FileCache>> =
    std::sync::LazyLock::new(FileCache::open);

/// The warning gosnowflake's package initialization prints (`SF_TEMPORARY_CREDENTIAL_CACHE_DIR`
/// set but unusable), until [`package_init`] hands it out.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
static INIT_WARNING: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Runs gosnowflake's package initialization of the credential storage (see
/// [`storage`]) when the Snowflake driver starts (`Db::open`). Every Go tbls process does
/// it at start-up, whatever the command; the Rust tbls only when a Snowflake DSN is used
/// (ADR-019: an incidental side effect of linking the driver). Returns the slog line Go
/// writes to stderr at that point, once (the first call that computed it).
pub fn package_init() -> Option<String> {
    #[cfg(target_os = "linux")]
    std::sync::LazyLock::force(&LINUX_STORAGE);
    INIT_WARNING.lock().ok().and_then(|mut w| w.take())
}

/// Kept for callers that check before using the cache: every platform tbls ships for is
/// reproduced.
pub fn supported() -> Result<()> {
    Ok(())
}

/// `hostWithOptionalPort`.
pub fn host_with_optional_port(cfg: &Config) -> String {
    let explicit = if cfg.port == 0 {
        false
    } else if cfg.protocol.eq_ignore_ascii_case("http") {
        cfg.port != 80
    } else {
        cfg.port != 443
    };
    if explicit {
        gonet::ip::join_host_port(&cfg.host, &cfg.port.to_string())
    } else {
        cfg.host.clone()
    }
}

/// `oauthTokenRequestURL`.
pub fn oauth_token_request_url(cfg: &Config) -> String {
    if !cfg.oauth_token_request_url.is_empty() {
        return cfg.oauth_token_request_url.clone();
    }
    let proto = if cfg.protocol.is_empty() {
        "https"
    } else {
        &cfg.protocol
    };
    format!(
        "{proto}://{}/oauth/token-request",
        host_with_optional_port(cfg)
    )
}

pub fn mfa_token_spec(cfg: &Config) -> Spec {
    Spec::HostUser {
        tt: TokenType::MfaToken,
        snowflake: host_with_optional_port(cfg),
        username: cfg.user.clone(),
    }
}

pub fn id_token_spec(cfg: &Config) -> Spec {
    Spec::HostUser {
        tt: TokenType::IdToken,
        snowflake: host_with_optional_port(cfg),
        username: cfg.user.clone(),
    }
}

pub fn oauth_access_token_spec(cfg: &Config) -> Spec {
    Spec::OAuth {
        tt: TokenType::OauthAccessToken,
        idp: oauth_token_request_url(cfg),
        snowflake: host_with_optional_port(cfg),
        username: cfg.user.clone(),
        role: cfg.role.clone(),
    }
}

pub fn oauth_refresh_token_spec(cfg: &Config) -> Spec {
    Spec::OAuth {
        tt: TokenType::OauthRefreshToken,
        idp: oauth_token_request_url(cfg),
        snowflake: host_with_optional_port(cfg),
        username: cfg.user.clone(),
        role: cfg.role.clone(),
    }
}

/// `strings.ToLower` (Go's Unicode tables, [`crate::gofmt::to_lower`]).
fn go_lower(s: &str) -> Result<String> {
    Ok(crate::gofmt::to_lower(s))
}

/// `normalizeURL`.
fn normalize_url(raw: &str) -> Result<String> {
    let mut s = raw;
    if let Some((_, after)) = s.split_once("://") {
        s = after;
    }
    let s = s.split('?').next().unwrap_or("");
    let s = s.split('#').next().unwrap_or("");
    let (mut authority, path) = match s.find('/') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, ""),
    };
    if let Some((_, host)) = authority.split_once('@') {
        authority = host;
    }
    go_lower(format!("{authority}{path}").trim_end_matches('/'))
}

/// `normalizeIdentifier`.
fn normalize_identifier(id: &str) -> Result<String> {
    if id.contains('"') {
        Ok(id.to_string())
    } else {
        go_lower(id)
    }
}

/// `json.Encoder` with `SetEscapeHTML(false)` (or `json.Marshal`, `html`) of a string.
fn write_string(out: &mut String, s: &str, html: bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' if html => {
                let b = c as u32 as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
            '\u{0}'..='\u{1f}' => {
                let b = c as u32 as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out.push('"');
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

impl Spec {
    /// `buildKey` (`None`: Go warns and skips the cache).
    pub fn build_key(&self) -> Result<Option<String>> {
        let (tt, fields) = match self {
            Spec::HostUser {
                tt,
                snowflake,
                username,
            } => {
                let sf = normalize_url(snowflake)?;
                let user = normalize_identifier(username)?;
                if sf.is_empty() || user.is_empty() {
                    return Ok(None);
                }
                (*tt, vec![("snowflake", sf), ("username", user)])
            }
            Spec::OAuth {
                tt,
                idp,
                snowflake,
                username,
                role,
            } => {
                let idp = normalize_url(idp)?;
                let sf = normalize_url(snowflake)?;
                let user = normalize_identifier(username)?;
                if sf.is_empty() || user.is_empty() || idp.is_empty() {
                    return Ok(None);
                }
                (
                    *tt,
                    vec![
                        ("idp", idp),
                        ("role", normalize_identifier(role)?),
                        ("snowflake", sf),
                        ("username", user),
                    ],
                )
            }
        };
        let mut j = String::from("{");
        for (i, (k, v)) in fields.iter().enumerate() {
            if i > 0 {
                j.push(',');
            }
            write_string(&mut j, k, false);
            j.push(':');
            write_string(&mut j, v, false);
        }
        j.push('}');
        Ok(Some(format!(
            "SnowflakeTokenCache.v2.{}.{}",
            tt.as_str(),
            sha256_hex(j.as_bytes())
        )))
    }
}

impl Store for FileCache {
    fn get(&self, spec: &Spec) -> Result<String> {
        FileCache::get(self, spec)
    }
    fn set(&self, spec: &Spec, value: &str) -> Result<()> {
        FileCache::set(self, spec, value)
    }
    fn delete(&self, spec: &Spec) -> Result<()> {
        FileCache::delete(self, spec)
    }
}

/// `fileBasedSecureStorageManager` (`None` from [`FileCache::open`]: the no-op manager).
#[derive(Debug, Clone)]
pub struct FileCache {
    dir: PathBuf,
    file: PathBuf,
    lock: PathBuf,
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

#[cfg(not(unix))]
impl FileCache {
    /// The file cache is only used on Linux ([`storage`]).
    pub fn open() -> Option<FileCache> {
        None
    }
    // Unreachable: `open` never returns a cache off Unix.
    pub fn get(&self, _spec: &Spec) -> Result<String> {
        Err(internal("file credential cache off Unix"))
    }
    pub fn set(&self, _spec: &Spec, _value: &str) -> Result<()> {
        Err(internal("file credential cache off Unix"))
    }
    pub fn delete(&self, _spec: &Spec) -> Result<()> {
        Err(internal("file credential cache off Unix"))
    }
}

#[cfg(unix)]
mod fsimpl {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    use std::time::Duration;

    /// `lookupCacheDir`, with Go's error texts.
    fn lookup_cache_dir(var: &str, segments: &[&str]) -> std::result::Result<PathBuf, String> {
        let pe = |op: &str, path: &str, e: &std::io::Error| {
            gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|t| t)
        };
        let val = env(var);
        if val.is_empty() {
            return Err(format!("environment variable {var} not set"));
        }
        let md = std::fs::metadata(&val).map_err(|e| {
            format!(
                "failed to stat {var}={val}, due to {}",
                pe("stat", &val, &e)
            )
        })?;
        if !md.is_dir() {
            return Err(format!(
                "environment variable {var}={val} is not a directory"
            ));
        }
        let mut p = val.clone();
        for s in segments {
            p = format!("{p}/{s}");
        }
        let cache_dir = PathBuf::from(datasource_rs::gopath::clean(&p));
        if let Some(parent) = cache_dir.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .map_err(|e| pe("mkdir", &parent.to_string_lossy(), &e))?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&cache_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(pe("mkdir", &cache_dir.to_string_lossy(), &e)),
        }
        Ok(cache_dir)
    }

    /// `unix.O_NOFOLLOW` on Linux.
    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW: i32 = 0x8000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_NOFOLLOW: i32 = 0x20000;

    /// `user.Current().Uid`: the real user id (`getuid`), from procfs.
    fn current_uid() -> Option<u32> {
        let s = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = s.lines().find(|l| l.starts_with("Uid:"))?;
        line.split_whitespace().nth(1)?.parse().ok()
    }

    fn owner_ok(f: &File) -> bool {
        match (f.metadata(), current_uid()) {
            (Ok(m), Some(uid)) => m.uid() == uid,
            _ => false,
        }
    }

    fn perm_is(f: &File, want: u32) -> bool {
        f.metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o777 == want)
    }

    fn is_regular(f: &File) -> bool {
        f.metadata().is_ok_and(|m| m.file_type().is_file())
    }

    /// gosnowflake's random lock back-off (`chooseRandomFromRange`).
    fn rand_range(min: f64, max: f64) -> f64 {
        let mut b = [0u8; 8];
        let _ = getrandom::getrandom(&mut b);
        let f = (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64;
        f * (max - min) + min
    }

    impl FileCache {
        /// `newFileBasedSecureStorageManager` (directory lookup and creation), or `None` when no
        /// directory is usable (the no-op manager).
        pub fn open() -> Option<FileCache> {
            let confs: [(&str, &[&str]); 3] = [
                ("SF_TEMPORARY_CREDENTIAL_CACHE_DIR", &[]),
                ("XDG_CACHE_HOME", &["snowflake"]),
                ("HOME", &[".cache", "snowflake"]),
            ];
            for (var, segs) in confs {
                match lookup_cache_dir(var, segs) {
                    Ok(dir) => {
                        let name = match env("SF_TEMPORARY_CREDENTIAL_CACHE_FILE_NAME") {
                            n if n.is_empty() => "credential_cache_v2.json".to_string(),
                            n => n,
                        };
                        let file = PathBuf::from(datasource_rs::gopath::clean(&format!(
                            "{}/{name}",
                            dir.to_string_lossy()
                        )));
                        let lock = PathBuf::from(format!("{}.lck", file.to_string_lossy()));
                        return Some(FileCache { dir, file, lock });
                    }
                    Err(e) => {
                        if var == "SF_TEMPORARY_CREDENTIAL_CACHE_DIR" && !env(var).is_empty() {
                            // `logger.Warnf` during package variable initialization, before
                            // driver.go's init lowers the level to error: it is printed.
                            let msg = format!(
                                "{var} is set but unusable; token caching is disabled. {e}"
                            );
                            if let Ok(mut w) = super::INIT_WARNING.lock() {
                                *w = Some(crate::log::format_record(
                                    &crate::log::now_rfc3339_nano(),
                                    crate::log::WARN,
                                    "secure_storage_manager.go:264",
                                    &msg,
                                    None,
                                ));
                            }
                            return None;
                        }
                    }
                }
            }
            None
        }

        /// `withLock`: the action runs on the open cache file while `<file>.lck` is locked.
        fn with_lock(&self, action: &mut dyn FnMut(&mut File)) {
            let Ok(dir) = File::open(&self.dir) else {
                return;
            };
            let verify =
                !env("SKIP_TOKEN_FILE_PERMISSIONS_VERIFICATION").eq_ignore_ascii_case("true");
            if verify && (!owner_ok(&dir) || !perm_is(&dir, 0o700)) {
                return;
            }
            let Ok(lock) = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&self.lock)
            else {
                return;
            };
            if !is_regular(&lock) || (verify && !owner_ok(&lock)) {
                return;
            }
            let base: f64 = 100.0 * 1e6; // 100 ms in ns
            let mut sleep = base;
            let mut locked = false;
            for attempt in 0..20 {
                match lock.try_lock() {
                    Ok(()) => {
                        locked = true;
                        break;
                    }
                    Err(std::fs::TryLockError::WouldBlock) => {}
                    Err(_) => return,
                }
                if attempt < 19 {
                    let upper = (sleep * 3.0).min(base * 16.0);
                    sleep = rand_range(base, upper).trunc();
                    std::thread::sleep(Duration::from_nanos(sleep as u64));
                }
            }
            if !locked {
                return;
            }
            if let Some(mut f) = self.open_cache_file()
                && (!verify || (owner_ok(&f) && perm_is(&f, 0o600)))
            {
                action(&mut f);
            }
            let _ = lock.unlock();
        }

        /// `openCacheFile`.
        fn open_cache_file(&self) -> Option<File> {
            let existing = |p: &Path| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(O_NOFOLLOW)
                    .open(p)
            };
            match existing(&self.file) {
                Ok(f) => return is_regular(&f).then_some(f),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&self.file)
            {
                Ok(f) => Some(f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let f = existing(&self.file).ok()?;
                    is_regular(&f).then_some(f)
                }
                Err(_) => None,
            }
        }

        pub fn get(&self, spec: &Spec) -> Result<String> {
            let Some(key) = spec.build_key()? else {
                return Ok(String::new());
            };
            let mut ret = String::new();
            let mut fail = None;
            self.with_lock(&mut |f| match read_cache(f) {
                Ok(Some(entries)) => {
                    if let Some(Some(Kind::String(s))) = tokens(&entries)
                        .and_then(|t| last(t, &key))
                        .map(|n| Some(n.kind.clone()))
                    {
                        ret = s;
                    }
                }
                Ok(None) => {}
                Err(e) => fail = Some(e),
            });
            match fail {
                Some(e) => Err(e),
                None => Ok(ret),
            }
        }

        pub fn set(&self, spec: &Spec, value: &str) -> Result<()> {
            if value.is_empty() {
                crate::log::global().debug(
                    "secure_storage_manager.go:357",
                    "no token provided",
                    None,
                );
                return Ok(());
            }
            let Some(key) = spec.build_key()? else {
                return Ok(());
            };
            let mut fail = None;
            self.with_lock(&mut |f| {
                let entries = match read_cache(f) {
                    Ok(Some(e)) => e,
                    Ok(None) => Vec::new(),
                    Err(e) => {
                        fail = Some(e);
                        return;
                    }
                };
                let mut toks = tokens(&entries).cloned().unwrap_or_default();
                toks.retain(|(k, _)| *k != key);
                toks.push((
                    key.clone(),
                    Node {
                        kind: Kind::String(value.to_string()),
                        start: 0,
                        end: 0,
                    },
                ));
                let mut entries = entries;
                entries.retain(|(k, _)| k != "tokens");
                entries.push((
                    "tokens".to_string(),
                    Node {
                        kind: Kind::Object(toks),
                        start: 0,
                        end: 0,
                    },
                ));
                let name = self.file.to_string_lossy().into_owned();
                match write_cache(f, &name, &entries) {
                    Ok(Ok(())) => crate::log::global().debug(
                        "secure_storage_manager.go:379",
                        &format!("Set credential succeeded. Key: {key}, file location: {name}"),
                        None,
                    ),
                    Ok(Err(e)) => crate::log::global().warn(
                        "secure_storage_manager.go:377",
                        &format!("Set credential failed. Unable to write cache. {e}"),
                        None,
                    ),
                    Err(e) => fail = Some(e),
                }
            });
            fail.map_or(Ok(()), Err)
        }

        pub fn delete(&self, spec: &Spec) -> Result<()> {
            let Some(key) = spec.build_key()? else {
                return Ok(());
            };
            let mut fail = None;
            self.with_lock(&mut |f| {
                let entries = match read_cache(f) {
                    Ok(Some(e)) => e,
                    Ok(None) => return,
                    Err(e) => {
                        fail = Some(e);
                        return;
                    }
                };
                // delete(ssm.getTokens(credCache), key): a `tokens` value that is not an
                // object is a fresh map Go throws away.
                let mut entries = entries;
                for (k, v) in entries.iter_mut() {
                    if k == "tokens"
                        && let Kind::Object(t) = &mut v.kind
                    {
                        t.retain(|(n, _)| *n != key);
                    }
                }
                let name = self.file.to_string_lossy().into_owned();
                match write_cache(f, &name, &entries) {
                    Ok(Ok(())) => crate::log::global().debug(
                        "secure_storage_manager.go:574",
                        &format!("Deleted credential succeeded. Key: {key}, file location: {name}"),
                        None,
                    ),
                    Ok(Err(e)) => crate::log::global().warn(
                        "secure_storage_manager.go:572",
                        &format!("Set credential failed. Unable to write cache. {e}"),
                        None,
                    ),
                    Err(e) => fail = Some(e),
                }
            });
            fail.map_or(Ok(()), Err)
        }
    }
}

/// The last value of `key` in a decoded object (Go map semantics: later keys win).
fn last<'a>(o: &'a [(String, Node)], key: &str) -> Option<&'a Node> {
    o.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// `getTokens`: the `tokens` object, deduplicated (map semantics).
fn tokens(entries: &[(String, Node)]) -> Option<&Vec<(String, Node)>> {
    match &last(entries, "tokens")?.kind {
        Kind::Object(t) => Some(t),
        _ => None,
    }
}

/// `readTemporaryCacheFile`: `Ok(None)` for an unusable file (Go: an error, logged), the
/// top-level map otherwise (with keys deduplicated, later ones winning).
fn read_cache(f: &mut File) -> Result<Option<Vec<(String, Node)>>> {
    let mut data = Vec::new();
    if f.read_to_end(&mut data).is_err() {
        return Ok(Some(Vec::new()));
    }
    if f.seek(SeekFrom::Start(0)).is_err() {
        return Ok(None);
    }
    if data.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let Ok(node) = gojsonc::parse(&data) else {
        return Ok(None);
    };
    let Kind::Object(entries) = node.kind else {
        return Ok(None);
    };
    // A float64 out of range fails Unmarshal (Go: an error, logged).
    if !numbers_ok(&entries) {
        return Ok(None);
    }
    Ok(Some(dedup(entries)))
}

fn numbers_ok(o: &[(String, Node)]) -> bool {
    fn ok(n: &Node) -> bool {
        match &n.kind {
            Kind::Number(s) => s.parse::<f64>().is_ok_and(f64::is_finite),
            Kind::Array(a) => a.iter().all(ok),
            Kind::Object(o) => o.iter().all(|(_, v)| ok(v)),
            _ => true,
        }
    }
    o.iter().all(|(_, v)| ok(v))
}

/// Map semantics for one object level: one entry per key, the last value.
fn dedup(o: Vec<(String, Node)>) -> Vec<(String, Node)> {
    let mut out: Vec<(String, Node)> = Vec::new();
    for (k, v) in o {
        out.retain(|(x, _)| *x != k);
        out.push((k, v));
    }
    out
}

/// `writeTemporaryCacheFile`: `json.Marshal(map[string]any)` over the file's contents.
/// `Ok(Err(text))` is Go's error (the callers warn and go on).
fn write_cache(
    f: &mut File,
    file_name: &str,
    entries: &[(String, Node)],
) -> Result<std::result::Result<(), String>> {
    let mut out = String::new();
    marshal_object(&mut out, entries)?;
    let name = || file_name.to_string();
    if let Err(e) = f.seek(SeekFrom::Start(0)) {
        return Ok(Err(format!(
            "cannot seek to the beginning of a cache file. {}",
            crate::easylog::path_error("seek", &name(), &e)
        )));
    }
    if let Err(e) = f.set_len(0) {
        return Ok(Err(format!(
            "error while truncating credentials cache. {}",
            crate::easylog::path_error("truncate", &name(), &e)
        )));
    }
    if let Err(e) = f.write_all(out.as_bytes()) {
        return Ok(Err(format!(
            "failed to write the credential cache file: {}",
            crate::easylog::path_error("write", &name(), &e)
        )));
    }
    Ok(Ok(()))
}

fn marshal_object(out: &mut String, o: &[(String, Node)]) -> Result<()> {
    let mut d = dedup(o.to_vec());
    // Go sorts map keys bytewise.
    d.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out.push('{');
    for (i, (k, v)) in d.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_string(out, k, true);
        out.push(':');
        marshal(out, v)?;
    }
    out.push('}');
    Ok(())
}

fn marshal(out: &mut String, n: &Node) -> Result<()> {
    match &n.kind {
        Kind::Null => out.push_str("null"),
        Kind::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Kind::Number(s) => {
            // `read_cache` only keeps files whose numbers are finite float64s.
            let f: f64 = s
                .parse()
                .map_err(|_| internal("credential cache number checked on read"))?;
            out.push_str(&format_json_float(f));
        }
        Kind::String(s) => write_string(out, s, true),
        Kind::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                marshal(out, x)?;
            }
            out.push(']');
        }
        Kind::Object(o) => marshal_object(out, o)?,
    }
    Ok(())
}

/// `json.Marshal` of a float64 (ES6 number formatting: 'f' unless the magnitude is below
/// 1e-6 or at least 1e21, then 'e' without a leading zero in the exponent).
pub fn format_json_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let s = format!("{f:e}");
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let neg = mant.starts_with('-');
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    let a = f.abs();
    if !(1e-6..1e21).contains(&a) {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&exp.unsigned_abs().to_string());
        return out;
    }
    let dp = exp + 1;
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..(-dp) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let dp = dp as usize;
        if digits.len() <= dp {
            out.push_str(&digits);
            for _ in digits.len()..dp {
                out.push('0');
            }
        } else {
            out.push_str(&digits[..dp]);
            out.push('.');
            out.push_str(&digits[dp..]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        for (f, s) in [
            (1.0, "1"),
            (1e21, "1e+21"),
            (1.5e-7, "1.5e-7"),
            (0.000001, "0.000001"),
            (123456789012.0, "123456789012"),
            (-2.5, "-2.5"),
        ] {
            assert_eq!(format_json_float(f), s);
        }
    }

    #[test]
    fn keys() {
        let s = Spec::HostUser {
            tt: TokenType::MfaToken,
            snowflake: "HTTP://User@Acc.Snowflakecomputing.com:8080/".into(),
            username: "Bob".into(),
        };
        let k = s.build_key().unwrap().unwrap();
        assert!(k.starts_with("SnowflakeTokenCache.v2.MfaToken."));
        let j = r#"{"snowflake":"acc.snowflakecomputing.com:8080","username":"bob"}"#;
        assert!(k.ends_with(&sha256_hex(j.as_bytes())));
    }
}
