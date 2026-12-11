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
            None => std::env::var_os(key).map(|v| v.to_string_lossy().into_owned()),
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

    /// The name of a process environment variable this crate may read (`AWS_*`, the home
    /// directory variables, `REQUEST_METHOD`, `_X_AMZN_TRACE_ID`) whose value is not UTF-8.
    /// [`Env::lookup`] can only hand such a value on with replacement characters, where Go
    /// uses the bytes (paths it opens and prints, header values), so the caller declines.
    /// `None` for a fixed or given base.
    pub fn non_utf8_var(&self) -> Option<String> {
        if self.base.is_some() {
            return None;
        }
        std::env::vars_os().find_map(|(k, v)| {
            let k = k.to_str()?;
            let read = k.starts_with("AWS_")
                || matches!(
                    k,
                    "HOME" | "USERPROFILE" | "REQUEST_METHOD" | "_X_AMZN_TRACE_ID"
                );
            let overlaid = self.overlay.iter().any(|(o, _)| o == k);
            (read && !overlaid && v.to_str().is_none()).then(|| k.to_string())
        })
    }
}
