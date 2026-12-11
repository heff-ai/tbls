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
    /// An error whose Go text is not known.
    Unsupported(String),
}

fn open(path: &str) -> Result<std::fs::File, FsError> {
    std::fs::File::open(path).map_err(|e| match errno_text(&e) {
        Some(t) => FsError::Go(format!("open {path}: {t}")),
        None => FsError::Unsupported(format!("open {path}: {e}")),
    })
}

/// `os.ReadFile(path)`; `limit` reads at most that many bytes (`io.LimitReader`).
pub fn read_file(path: &str, limit: Option<u64>) -> Result<Vec<u8>, FsError> {
    let f = open(path)?;
    let mut buf = Vec::new();
    let r = match limit {
        Some(n) => f.take(n).read_to_end(&mut buf),
        None => {
            let mut f = f;
            f.read_to_end(&mut buf)
        }
    };
    r.map_err(|e| match errno_text(&e) {
        Some(t) => FsError::Go(format!("read {path}: {t}")),
        None => FsError::Unsupported(format!("read {path}: {e}")),
    })?;
    Ok(buf)
}

/// The process environment as Go's `os.Getenv` / `os.LookupEnv` see it, with an overlay
/// of variables tbls sets with `os.Setenv` before the client is built.
pub trait Env: Send + Sync {
    /// `os.LookupEnv(key)`. Values that are not valid UTF-8 must be reported by
    /// [`Env::non_utf8`] instead.
    fn lookup(&self, key: &str) -> Option<String>;

    /// True when `key` is set to a value that is not valid UTF-8 (not reproduced).
    fn non_utf8(&self, _key: &str) -> bool {
        false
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
        std::env::var_os(key).and_then(|v| v.into_string().ok())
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
