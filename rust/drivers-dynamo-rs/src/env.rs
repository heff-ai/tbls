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

    /// `os.Getenv`.
    pub fn get(&self, key: &str) -> String {
        self.lookup(key).unwrap_or_default()
    }
}

