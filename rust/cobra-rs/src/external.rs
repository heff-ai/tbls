//! External subcommands (`cmd/root.go`, approved extensibility feature, ADR-011 exception 2):
//! `tbls <name> ...` runs `tbls-<name>` found on `PATH` (`safeexec.LookPath`) with tbls' own
//! environment variables `TBLS_DSN`, `TBLS_CONFIG_PATH` and `TBLS_SCHEMA`, stdin, stdout and
//! stderr passed through.

use std::io::Write;
use std::path::PathBuf;

use config_rs::{Config, ConfigOption};

use crate::cli::print_error;
use crate::gopath;
use crate::gostr::quote;
use crate::gosys::{errno_text, signal_text};
use crate::{Done, Env, Outcome, SchemaLoader};

/// The effective user and groups `faccessat(..., X_OK, AT_EACCESS)` checks against, read from
/// `/proc/self/status`.
struct Creds {
    euid: u32,
    egid: u32,
    groups: Vec<u32>,
}

impl Creds {
    fn read() -> Option<Creds> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let field = |key: &str| -> Option<Vec<u32>> {
            let line = status.lines().find(|l| l.starts_with(key))?;
            line[key.len()..]
                .split_whitespace()
                .map(|n| n.parse().ok())
                .collect()
        };
        let uids = field("Uid:")?;
        let gids = field("Gid:")?;
        Some(Creds {
            euid: *uids.get(1)?,
            egid: *gids.get(1)?,
            groups: field("Groups:").unwrap_or_default(),
        })
    }
}

/// os/exec `findExecutable`: `os.Stat` (not a directory) and `unix.Eaccess(file, X_OK)`.
#[cfg(unix)]
fn find_executable(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = std::fs::metadata(path) else {
        return false;
    };
    if md.is_dir() {
        return false;
    }
    let mode = md.mode();
    match Creds::read() {
        // Root (CAP_DAC_OVERRIDE) may execute a file with any execute bit; Go's own
        // fallback checks the same bits.
        None => mode & 0o111 != 0,
        Some(c) if c.euid == 0 => mode & 0o111 != 0,
        Some(c) => {
            let bits = if md.uid() == c.euid {
                mode >> 6
            } else if md.gid() == c.egid || c.groups.contains(&md.gid()) {
                mode >> 3
            } else {
                mode
            };
            bits & 0o1 != 0
        }
    }
}

#[cfg(not(unix))]
fn find_executable(_path: &str) -> bool {
    false
}

/// `safeexec.LookPath(file)`: os/exec `LookPath`, with a match in a relative `PATH` entry
/// accepted (safeexec drops `exec.ErrDot`). `None` is any lookup error.
pub fn look_path(file: &str, env: &Env) -> Option<String> {
    if matches!(file, "" | "." | "..") {
        return None;
    }
    if file.contains('/') {
        return find_executable(file).then(|| file.to_string());
    }
    let path = env.path.as_deref().unwrap_or("");
    if path.is_empty() {
        return None;
    }
    for dir in path.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let candidate = gopath::join(dir, file);
        if find_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// An external subcommand ready to run: everything tbls does before `exec.Command(...).Run()`
/// is done (config loaded, schema written), nothing is printed yet.
#[derive(Debug)]
pub struct External {
    /// Written to stderr before the subcommand starts (the TBLS_SCHEMA warning).
    pub warning: Vec<u8>,
    pub bin: String,
    pub args: Vec<String>,
    /// Added to the inherited environment (a later value of the same name wins, as in Go).
    pub env: Vec<(String, String)>,
    schema_file: Option<PathBuf>,
}

/// `os.CreateTemp("", "TBLS_SCHEMA")`: the file and its path, or Go's error text.
fn create_temp(env: &Env) -> Result<(std::fs::File, PathBuf), Result<String, String>> {
    use std::hash::{BuildHasher, Hasher};
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let dir = match env.tmpdir.as_deref() {
        Some(d) if !d.is_empty() => d.to_string(),
        _ => "/tmp".to_string(),
    };
    let prefix = if dir.ends_with('/') {
        format!("{dir}TBLS_SCHEMA")
    } else {
        format!("{dir}/TBLS_SCHEMA")
    };
    let state = std::collections::hash_map::RandomState::new();
    for attempt in 0u32..10000 {
        let mut h = state.build_hasher();
        h.write_u32(attempt);
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        let name = format!("{prefix}{}", h.finish() as u32);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&name) {
            Ok(f) => return Ok((f, PathBuf::from(name))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(match e.raw_os_error() {
                    Some(n) => Ok(format!("createtemp {prefix}*: {}", errno_text(n))),
                    None => Err(format!("createtemp: {e}")),
                });
            }
        }
    }
    Err(Ok(format!("createtemp {prefix}*: file exists")))
}

impl External {
    /// `cmd/root.go:156-189`, up to the subcommand's start.
    pub(crate) fn prepare(
        bin: String,
        args: &[String],
        config_path: &str,
        dsn: &str,
        env: &Env,
        loader: &mut dyn SchemaLoader,
    ) -> Result<External, Outcome> {
        if env.debug() {
            return Err(Outcome::Decline(
                "DEBUG: an error after the subcommand ran would need Go stack traces".into(),
            ));
        }
        if env.godebug.as_deref().is_some_and(|g| !g.is_empty()) {
            return Err(Outcome::Decline("GODEBUG may change os/exec".into()));
        }
        if !cfg!(target_os = "linux") {
            return Err(Outcome::Decline(
                "errno and signal texts are Linux's".into(),
            ));
        }
        let go = |e: schema_rs::Error| match e {
            schema_rs::Error::Go(m) => print_error(env, &m),
            schema_rs::Error::Unsupported(r) => Outcome::Decline(r),
        };
        let mut cfg = Config::new().map_err(go)?;
        let mut opts = Vec::new();
        if !dsn.is_empty() {
            opts.push(ConfigOption::DsnUrl(dsn.to_string()));
        }
        cfg.load(config_path, &opts).map_err(go)?;
        let mut vars = vec![
            ("TBLS_DSN".to_string(), cfg.dsn.url.clone()),
            ("TBLS_CONFIG_PATH".to_string(), cfg.path.clone()),
        ];
        let mut warning = Vec::new();
        let mut schema_file = None;
        match loader.load(&mut cfg) {
            Err(schema_rs::Error::Go(m)) => {
                warning = format!(
                    "Warning: TBLS_SCHEMA is not set because the schema could not be loaded: {m}\n"
                )
                .into_bytes();
            }
            Err(schema_rs::Error::Unsupported(r)) => return Err(Outcome::Decline(r)),
            Ok(s) => {
                let (mut f, path) = match create_temp(env) {
                    Ok(v) => v,
                    Err(Ok(message)) => return Err(print_error(env, &message)),
                    Err(Err(reason)) => return Err(Outcome::Decline(reason)),
                };
                if let Err(e) = f.write_all(&s.to_json_output(true)) {
                    let _ = std::fs::remove_file(&path);
                    return Err(Outcome::Decline(format!("writing TBLS_SCHEMA: {e}")));
                }
                vars.push((
                    "TBLS_SCHEMA".to_string(),
                    path.to_string_lossy().into_owned(),
                ));
                schema_file = Some(path);
            }
        }
        Ok(External {
            warning,
            bin,
            args: args.to_vec(),
            env: vars,
            schema_file,
        })
    }

    /// Prints the warning, runs the subcommand with inherited stdin/stdout/stderr, removes the
    /// TBLS_SCHEMA file and returns what tbls prints afterwards and its exit code. A failed
    /// subcommand is not propagated: tbls prints `exit status N` on stdout and exits 1.
    pub fn run(self) -> Done {
        self.run_inner()
        // Drop removes the TBLS_SCHEMA file (Go's `defer os.Remove`).
    }

    fn run_inner(&self) -> Done {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr
            .write_all(&self.warning)
            .and_then(|()| stderr.flush());
        drop(stderr);
        let _ = std::io::stdout().lock().flush();
        let fail = |message: String| Done {
            stdout: format!("{message}\n").into_bytes(),
            stderr: Vec::new(),
            code: 1,
        };
        if !self.bin.contains('/') {
            // exec.Command looks the bare name up again and keeps exec.ErrDot.
            return fail(format!(
                "exec: {}: cannot run executable found relative to current directory",
                quote(&self.bin)
            ));
        }
        let mut command = std::process::Command::new(&self.bin);
        command.args(&self.args);
        for (k, v) in &self.env {
            command.env(k, v);
        }
        match command.status() {
            Err(e) => match e.raw_os_error() {
                Some(n) => fail(format!("fork/exec {}: {}", self.bin, errno_text(n))),
                None => fail(format!("fork/exec {}: {e}", self.bin)),
            },
            Ok(status) => {
                if status.success() {
                    return Done {
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        code: 0,
                    };
                }
                fail(process_state_text(&status))
            }
        }
    }
}

impl Drop for External {
    fn drop(&mut self) {
        if let Some(p) = self.schema_file.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// `(*os.ProcessState).String()` for a finished child.
#[cfg(unix)]
fn process_state_text(status: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    let mut res = if let Some(code) = status.code() {
        format!("exit status {code}")
    } else if let Some(sig) = status.signal() {
        format!("signal: {}", signal_text(sig))
    } else {
        String::new()
    };
    if status.core_dumped() {
        res.push_str(" (core dumped)");
    }
    res
}

#[cfg(not(unix))]
fn process_state_text(status: &std::process::ExitStatus) -> String {
    format!("exit status {}", status.code().unwrap_or(1))
}
