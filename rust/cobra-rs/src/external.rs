//! External subcommands (`cmd/root.go`, approved extensibility feature, ADR-011 exception 2):
//! `tbls <name> ...` runs `tbls-<name>` found on `PATH` (`safeexec.LookPath`) with tbls' own
//! environment variables `TBLS_DSN`, `TBLS_CONFIG_PATH` and `TBLS_SCHEMA`, stdin, stdout and
//! stderr passed through.
//!
//! Per OS, as Go 1.27.3 and `cli/safeexec` v1.0.1 do it: linux checks execute permission like
//! `faccessat(..., X_OK, AT_EACCESS)` from `/proc/self/status`; darwin calls `faccessat`;
//! windows looks up `tbls-<name>` with `PATHEXT` (`safeexec.LookPath`, which skips the current
//! directory) and runs `.exe`/`.com` files found under an absolute `PATH` entry (other
//! matches decline). Error and exit texts come from `gosys` (errno, signal, windows'
//! hexadecimal exit codes).

use std::io::Write;
use std::path::PathBuf;

use config_rs::{Config, ConfigOption};

use crate::cli::print_error;
#[cfg(unix)]
use crate::gopath;
use crate::gostr::quote;
use crate::gosys::errno_text;
use crate::{Done, Env, Outcome, SchemaLoader};

/// The effective user and groups `faccessat(..., X_OK, AT_EACCESS)` checks against, read from
/// `/proc/self/status`.
#[cfg(target_os = "linux")]
struct Creds {
    euid: u32,
    egid: u32,
    groups: Vec<u32>,
}

#[cfg(target_os = "linux")]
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

/// os/exec `findExecutable` on darwin: `os.Stat` (not a directory), then
/// `unix.Eaccess(file, X_OK)` (`faccessat(AT_FDCWD, file, X_OK, AT_EACCESS)`); `ENOSYS` or
/// `EPERM` fall back to the permission bits.
#[cfg(target_os = "macos")]
fn find_executable(path: &str) -> bool {
    use nix::errno::Errno;
    use nix::fcntl::{AT_FDCWD, AtFlags};
    use nix::unistd::{AccessFlags, faccessat};
    use std::os::unix::fs::PermissionsExt;
    let Ok(md) = std::fs::metadata(path) else {
        return false;
    };
    if md.is_dir() {
        return false;
    }
    match faccessat(AT_FDCWD, path, AccessFlags::X_OK, AtFlags::AT_EACCESS) {
        Ok(()) => true,
        Err(Errno::ENOSYS | Errno::EPERM) => md.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// os/exec `findExecutable`: `os.Stat` (not a directory) and `unix.Eaccess(file, X_OK)`.
#[cfg(all(unix, not(target_os = "macos")))]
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

/// `safeexec.LookPath(file)` on windows (`lookpath_windows.go`): `PATHEXT` (lowercased, a
/// missing dot added; `.com;.exe;.bat;.cmd` when unset), a name with `:`, `\` or `/` tried
/// directly, else each `PATH` entry (`filepath.SplitList`, quotes removed; the current
/// directory is never searched implicitly). `None` is any lookup error.
#[cfg(windows)]
pub fn look_path(file: &str, env: &Env) -> Option<String> {
    use gosys::filepath::Windows;
    let x = std::env::var_os("PATHEXT")
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exts: Vec<String> = if x.is_empty() {
        [".com", ".exe", ".bat", ".cmd"].map(String::from).to_vec()
    } else {
        x.to_lowercase()
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| {
                if e.starts_with('.') {
                    e.to_string()
                } else {
                    format!(".{e}")
                }
            })
            .collect()
    };
    let chk_stat = |f: &str| std::fs::metadata(f).is_ok_and(|m| !m.is_dir());
    let find = |f: &str| -> Option<String> {
        if exts.is_empty() {
            return chk_stat(f).then(|| f.to_string());
        }
        let has_ext = f
            .rfind('.')
            .is_some_and(|i| match f.rfind([':', '\\', '/']) {
                Some(j) => j < i,
                None => true,
            });
        if has_ext && chk_stat(f) {
            return Some(f.to_string());
        }
        exts.iter().map(|e| format!("{f}{e}")).find(|c| chk_stat(c))
    };
    if file.contains([':', '\\', '/']) {
        return find(file);
    }
    let path = env.path.as_deref().unwrap_or("");
    Windows
        .split_list(path)
        .iter()
        .find_map(|dir| find(&Windows.join(&[dir, file])))
}

#[cfg(not(any(unix, windows)))]
pub fn look_path(_file: &str, _env: &Env) -> Option<String> {
    None
}

/// `safeexec.LookPath(file)`: os/exec `LookPath`, with a match in a relative `PATH` entry
/// accepted (safeexec drops `exec.ErrDot`). `None` is any lookup error.
#[cfg(unix)]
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

/// `os.CreateTemp("", "TBLS_SCHEMA")`: the file and its path. Its error names a random file,
/// so it is not reproduced (the caller declines before anything is printed).
fn create_temp(env: &Env) -> Result<(std::fs::File, PathBuf), String> {
    use std::hash::{BuildHasher, Hasher};
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    // os.TempDir: $TMPDIR or /tmp on Unix; GetTempPath2W on windows (its trailing `\\`
    // removed except after a drive).
    let dir = if cfg!(windows) {
        let d = std::env::temp_dir().to_string_lossy().into_owned();
        let b = d.as_bytes();
        if (b.len() == 3 && b.get(1) == Some(&b':')) || !d.ends_with('\\') {
            d
        } else {
            d[..d.len() - 1].to_string()
        }
    } else {
        match env.tmpdir.as_deref() {
            Some(d) if !d.is_empty() => d.to_string(),
            _ => "/tmp".to_string(),
        }
    };
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let prefix = if dir.ends_with(['/', sep]) {
        format!("{dir}TBLS_SCHEMA")
    } else {
        format!("{dir}{sep}TBLS_SCHEMA")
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
                // Go reports the random name it tried (`open /dir/TBLS_SCHEMA123: ...`).
                return Err(format!("os.CreateTemp: {e}"));
            }
        }
    }
    Err("os.CreateTemp: no free name".to_string())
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
        if gosys::platform().is_none() {
            return Err(Outcome::Decline(
                "Go's errno and signal texts on this platform are not reproduced".into(),
            ));
        }
        if cfg!(windows) {
            // A relative match goes through os/exec's own LookPath again (ErrDot, the
            // current directory, PATHEXT); `.bat`/`.cmd` start through cmd.exe with an
            // argument quoting that differs from Rust's. Neither is reproduced.
            let ext = gosys::filepath::Windows.ext(&bin).to_ascii_lowercase();
            if !gosys::filepath::Windows.is_abs(&bin) || !matches!(ext.as_str(), ".exe" | ".com") {
                return Err(Outcome::Decline(format!(
                    "windows: running {bin} (relative or not .exe/.com) is not reproduced"
                )));
            }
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
                    Err(reason) => return Err(Outcome::Decline(reason)),
                };
                if let Err(e) = f.write_all(&s.to_json_output(true)) {
                    // `return err` runs `defer os.Remove(tmpfile.Name())`, then printError
                    // prints the encoder's *PathError (`write <path>: <errno text>`, e.g.
                    // `file too large` past RLIMIT_FSIZE).
                    let _ = std::fs::remove_file(&path);
                    let p = path.to_string_lossy();
                    return Err(match gosys::oserror::path_error_any("write", &p, &e) {
                        Ok(text) => print_error(env, &text),
                        Err(_) => Outcome::Decline(format!("writing TBLS_SCHEMA: {e}")),
                    });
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
        // cmd.PrintErrf ignores the write error (EPIPE on fd 2 kills, before the subcommand).
        if !self.warning.is_empty() {
            gostdio::print(gostdio::Stream::Stderr, &self.warning);
        }
        let _ = std::io::stdout().lock().flush();
        let fail = |message: String| Done {
            stdout: format!("{message}\n").into_bytes(),
            stderr: Vec::new(),
            code: 1,
            ..Done::default()
        };
        if cfg!(unix) && !self.bin.contains('/') {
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
            Err(e) => match e.raw_os_error().and_then(errno_text) {
                Some(t) => fail(format!("fork/exec {}: {t}", self.bin)),
                None => fail(format!("fork/exec {}: {e}", self.bin)),
            },
            Ok(status) => {
                if status.success() {
                    return Done {
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        code: 0,
                        ..Done::default()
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

/// `(*os.ProcessState).String()` for a finished child (`gosys`: decimal exit status, windows'
/// hexadecimal codes from 0x10000, `signal: <name>`, ` (core dumped)`).
fn process_state_text(status: &std::process::ExitStatus) -> String {
    gosys::process::process_state_text(status)
        .unwrap_or_else(|| format!("exit status {}", status.code().unwrap_or(1)))
}
