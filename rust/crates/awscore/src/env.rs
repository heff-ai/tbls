//! The process environment as Go sees it after `datasource.setEnvAWSCredentials`.

/// Environment lookups as Go sees them after `datasource.setEnvAWSCredentials`: the `aws_*`
/// DSN parameter that Go `os.Setenv`s, then the process environment.
#[derive(Debug, Clone, Default)]
pub struct Env {
    overlay: Vec<(String, String)>,
    base: Option<Vec<(String, String)>>,
}

impl Env {
    /// The process environment with `overlay` set on top (datasource-rs
    /// `Analysis::Dynamodb::env`).
    pub fn process(overlay: &[(String, String)]) -> Env {
        Env {
            overlay: overlay.to_vec(),
            base: None,
        }
    }

    /// A given environment (`base`, e.g. a child process's) with `overlay` set on top.
    pub fn with_base(base: Vec<(String, String)>, overlay: &[(String, String)]) -> Env {
        Env {
            overlay: overlay.to_vec(),
            base: Some(base),
        }
    }

    /// A fixed environment (tests).
    pub fn fixed(vars: &[(&str, &str)]) -> Env {
        Env {
            overlay: Vec::new(),
            base: Some(
                vars.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
        }
    }

    /// `os.LookupEnv`.
    pub fn lookup(&self, key: &str) -> Option<String> {
        if let Some((_, v)) = self.overlay.iter().rev().find(|(k, _)| k == key) {
            return Some(v.clone());
        }
        match &self.base {
            Some(b) => b
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone()),
            None => std::env::var_os(key).map(|v| escape_os(&v)),
        }
    }

    /// Go's `os.Environ()` (startup environment order, `os.Setenv` of the overlay applied in
    /// place or appended), as a child process started with `cmd.Env = os.Environ()` gets it.
    pub fn environ(&self) -> Vec<Vec<u8>> {
        let start: Vec<Vec<u8>> = match &self.base {
            None => goexec::startup_environ(),
            Some(b) => b
                .iter()
                .map(|(k, v)| format!("{k}={v}").into_bytes())
                .collect(),
        };
        goexec::go_environ(&start, &self.overlay)
    }

    /// `os.Getenv`.
    pub fn get(&self, key: &str) -> String {
        self.lookup(key).unwrap_or_default()
    }
}

/// The first of the 256 code points (U+10FF00..=U+10FFFF, private use) that carry the bytes
/// of a process environment value that are not UTF-8.
const ESC_BASE: u32 = 0x10_FF00;

/// A process environment value as a `String`: valid UTF-8 as is; on Unix each byte of an
/// invalid sequence becomes one private-use escape, which [`os_path`] turns back into the
/// byte (Go keeps the bytes: paths it opens). Elsewhere replacement characters.
pub fn escape_os(v: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let mut out = String::new();
        for chunk in v.as_bytes().utf8_chunks() {
            out.push_str(chunk.valid());
            for &b in chunk.invalid() {
                out.push(char::from_u32(ESC_BASE + u32::from(b)).unwrap_or('\u{FFFD}'));
            }
        }
        out
    }
    #[cfg(not(unix))]
    {
        v.to_string_lossy().into_owned()
    }
}

/// The OS path Go opens for `p`: escapes from [`escape_os`] back to their bytes.
pub fn os_path(p: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        if !p.chars().any(is_escape) {
            return std::path::PathBuf::from(p);
        }
        let mut b = Vec::with_capacity(p.len());
        for c in p.chars() {
            if is_escape(c) {
                b.push((u32::from(c) - ESC_BASE) as u8);
            } else {
                let mut buf = [0u8; 4];
                b.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
        std::path::PathBuf::from(std::ffi::OsString::from_vec(b))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(p)
    }
}

/// `s` as printed: escapes from [`escape_os`] as U+FFFD (Go writes the raw bytes; the
/// printing layer carries text).
pub fn shown(s: &str) -> String {
    if !s.chars().any(is_escape) {
        return s.to_string();
    }
    s.chars()
        .map(|c| if is_escape(c) { '\u{FFFD}' } else { c })
        .collect()
}

fn is_escape(c: char) -> bool {
    u32::from(c) >= ESC_BASE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn non_utf8_values_keep_their_bytes_for_paths() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let raw = b"/tmp/caf\xe9/x".to_vec();
        let v = std::ffi::OsString::from_vec(raw.clone());
        let s = escape_os(&v);
        assert_eq!(os_path(&s).as_os_str().as_bytes(), raw.as_slice());
        assert_eq!(shown(&s), "/tmp/caf\u{FFFD}/x");
        assert_eq!(os_path("/plain").to_str(), Some("/plain"));
    }
}
