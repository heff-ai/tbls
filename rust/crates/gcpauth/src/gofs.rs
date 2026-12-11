//! `os.ReadFile` and `os.Open` with Go's `*fs.PathError` texts, and the environment.

use std::io::Read;

fn errno_text(e: &std::io::Error) -> Option<String> {
    if let Some(n) = e.raw_os_error() {
        return Some(gonet::errno::errno_text(n));
    }
    if e.kind() == std::io::ErrorKind::InvalidInput {
        // A path with a NUL byte: Go's syscall.ByteSliceFromString returns EINVAL.
        return Some(gonet::errno::errno_text(gonet::errno::consts::EINVAL));
    }
    None
}

/// Why a file could not be read.
pub enum FsError {
    /// Go's error text (`open p: no such file or directory`, `read p: is a directory`).
    Go(String),
}

/// The text of an error Go's errno table does not name (the system's own description).
fn other_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_lowercase(),
        None => s,
    }
}

fn open(path: &std::path::Path, display: &str) -> Result<std::fs::File, FsError> {
    std::fs::File::open(path).map_err(|e| {
        FsError::Go(format!(
            "open {display}: {}",
            errno_text(&e).unwrap_or_else(|| other_text(&e))
        ))
    })
}

/// `os.ReadFile(path)`; `limit` reads at most that many bytes (`io.LimitReader`).
pub fn read_file(path: &str, limit: Option<u64>) -> Result<Vec<u8>, FsError> {
    read_file_os(std::path::Path::new(path), path, limit)
}

/// [`read_file`] of a path given as OS bytes (an environment value that is not UTF-8), shown
/// as `display` in errors.
pub fn read_file_os(
    path: &std::path::Path,
    display: &str,
    limit: Option<u64>,
) -> Result<Vec<u8>, FsError> {
    let path_str = display;
    let f = open(path, display)?;
    let mut buf = Vec::new();
    let r = match limit {
        Some(n) => f.take(n).read_to_end(&mut buf),
        None => {
            let mut f = f;
            f.read_to_end(&mut buf)
        }
    };
    r.map_err(|e| {
        FsError::Go(format!(
            "read {path_str}: {}",
            errno_text(&e).unwrap_or_else(|| other_text(&e))
        ))
    })?;
    Ok(buf)
}

/// The process environment as Go's `os.Getenv` / `os.LookupEnv` see it, with an overlay
/// of variables tbls sets with `os.Setenv` before the client is built.
pub trait Env: Send + Sync {
    /// `os.LookupEnv(key)`. Values that are not valid UTF-8 must be reported by
    /// [`Env::non_utf8`] instead.
    fn lookup(&self, key: &str) -> Option<String>;

    /// True when `key` is set to a value that is not valid UTF-8 ([`Env::lookup`] then
    /// returns it with U+FFFD; file paths are read with [`Env::lookup_os`]).
    fn non_utf8(&self, _key: &str) -> bool {
        false
    }

    /// The variables tbls `os.Setenv`s (in order), for `os.Environ()` of child processes.
    fn setenv_overlay(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// `os.LookupEnv(key)` as OS bytes (paths that are not UTF-8).
    fn lookup_os(&self, key: &str) -> Option<std::ffi::OsString> {
        self.lookup(key).map(Into::into)
    }

    /// `os.Getenv(key)`.
    fn get(&self, key: &str) -> String {
        self.lookup(key).unwrap_or_default()
    }
}

/// The real process environment plus an overlay (later entries win), e.g. the
/// `GOOGLE_APPLICATION_CREDENTIALS` value `datasource-rs` computes from the DSN.
#[derive(Debug, Clone, Default)]
pub struct ProcessEnv {
    pub overlay: Vec<(String, String)>,
}

impl Env for ProcessEnv {
    fn lookup(&self, key: &str) -> Option<String> {
        if let Some((_, v)) = self.overlay.iter().rev().find(|(k, _)| k == key) {
            return Some(v.clone());
        }
        std::env::var_os(key).map(|v| v.to_string_lossy().into_owned())
    }

    fn setenv_overlay(&self) -> Vec<(String, String)> {
        self.overlay.clone()
    }

    fn lookup_os(&self, key: &str) -> Option<std::ffi::OsString> {
        if let Some((_, v)) = self.overlay.iter().rev().find(|(k, _)| k == key) {
            return Some(v.into());
        }
        std::env::var_os(key)
    }

    fn non_utf8(&self, key: &str) -> bool {
        if self.overlay.iter().any(|(k, _)| k == key) {
            return false;
        }
        std::env::var_os(key).is_some_and(|v| v.into_string().is_err())
    }
}

/// A fixed environment (tests).
#[derive(Debug, Clone, Default)]
pub struct MapEnv(pub Vec<(String, String)>);

impl Env for MapEnv {
    fn lookup(&self, key: &str) -> Option<String> {
        self.0
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }
}
