//! Go 1.27.3 `os/exec` the way tbls' `datasource.AnalyzeWithExtDriver` uses it to run an
//! external database driver (README "External database driver", ADR-011 exception 2):
//!
//! ```go
//! bin, err := safeexec.LookPath(fmt.Sprintf("tbls-driver-%s", scheme))
//! envs := os.Environ()
//! envs = append(envs, fmt.Sprintf("TBLS_DSN=%s", urlstr))
//! c := exec.Command(bin)
//! c.Stdout = buf        // a pipe copied into a bytes.Buffer
//! c.Stderr = os.Stderr  // fd 2, inherited
//! c.Env = envs          // stdin is nil: /dev/null
//! err := c.Run()
//! ```
//!
//! What the child sees is reproduced, not only what tbls prints:
//!
//! - argv is `[bin]`; the environment is Go's `os.Environ()` (the startup environment with
//!   later duplicates of a name dropped, as `syscall.copyenv` does, and every `os.Setenv` tbls
//!   made applied in place) plus the extra variables, after `dedupEnv` (the last value of a
//!   name wins, in its position). The order is Go's, which `std::process::Command` (a sorted
//!   map) cannot give, so the child is started with `posix_spawn`.
//! - stdin is `/dev/null` (opened before the pipe, as `childStdin` does), stdout a pipe, fd 2
//!   the parent's fd 2 (close-on-exec cleared, like Go's `fd[i] == i` case).
//! - Signals: the child starts with the signal mask tbls started with (Go restores
//!   `m.sigmask`, the startup mask) and default dispositions for every signal the Go runtime
//!   installs a handler for (`runtime.clearSignalHandlers`); `SIGHUP`/`SIGINT` ignored at
//!   startup and the `_SigDefault` job-control signals keep their inherited disposition.
//!
//! Errors are Go's texts: `open /dev/null: ...`, `pipe2: ...`,
//! `exec: environment variable contains NUL`, `fork/exec <bin>: <errno>`, and
//! `(*os.ProcessState).String()` (`exit status N`, `signal: killed`, ` (core dumped)`).

#[cfg(unix)]
mod sys;

/// Why a run did not produce stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Go fails with this text (`err.Error()`).
    Go(String),
    /// Only on a platform without processes (not unix or windows): nothing was started; a
    /// port bug for every supported target, reported as an internal error.
    Internal(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// One environment entry as Go holds it (`key=value`, bytes; entries without `=` are kept).
pub type EnvEntry = Vec<u8>;

/// The startup environment as Go's runtime reads it (`envp`, in order, duplicates and entries
/// without `=` included).
pub fn startup_environ() -> Vec<EnvEntry> {
    #[cfg(target_os = "linux")]
    {
        // The kernel's copy of envp: the Rust port never calls setenv, so it is what the
        // process started with, byte for byte (std's `vars_os` drops entries without `=`).
        if let Ok(b) = std::fs::read("/proc/self/environ") {
            let mut v: Vec<EnvEntry> = b.split(|&c| c == 0).map(<[u8]>::to_vec).collect();
            if b.last() == Some(&0) || b.is_empty() {
                v.pop();
            }
            return v;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::env::vars_os()
            .map(|(k, v)| {
                let mut e = k.as_bytes().to_vec();
                e.push(b'=');
                e.extend_from_slice(v.as_bytes());
                e
            })
            .collect()
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Go `os.Environ()` after `os.Setenv(k, v)` for each of `setenv` in order: `syscall.copyenv`
/// keeps the first entry of each name (the name is the text before the first `=`, possibly
/// empty) and blanks later ones; `Setenv` replaces a known name in place or appends.
pub fn go_environ(startup: &[EnvEntry], setenv: &[(String, String)]) -> Vec<EnvEntry> {
    let mut envs: Vec<EnvEntry> = Vec::with_capacity(startup.len() + setenv.len());
    let mut index: std::collections::HashMap<Vec<u8>, usize> = std::collections::HashMap::new();
    for s in startup {
        match s.iter().position(|&c| c == b'=') {
            Some(j) => {
                let key = s.get(..j).unwrap_or_default().to_vec();
                if let std::collections::hash_map::Entry::Vacant(slot) = index.entry(key) {
                    slot.insert(envs.len());
                    envs.push(s.clone());
                } else {
                    envs.push(Vec::new());
                }
            }
            None => envs.push(s.clone()),
        }
    }
    for (k, v) in setenv {
        let mut kv = k.as_bytes().to_vec();
        kv.push(b'=');
        kv.extend_from_slice(v.as_bytes());
        match index.get(k.as_bytes()) {
            Some(&i) => {
                if let Some(slot) = envs.get_mut(i) {
                    *slot = kv;
                }
            }
            None => {
                index.insert(k.as_bytes().to_vec(), envs.len());
                envs.push(kv);
            }
        }
    }
    envs.retain(|e| !e.is_empty());
    envs
}

/// os/exec `dedupEnv` on Unix: the last entry of each name wins, in its position; an entry
/// with NUL is dropped and reported (`exec: environment variable contains NUL`); entries
/// without `=` are kept (empty ones dropped).
pub fn dedup_env(env: &[EnvEntry]) -> (Vec<EnvEntry>, Option<String>) {
    let mut err = None;
    let mut out: Vec<EnvEntry> = Vec::with_capacity(env.len());
    let mut saw: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    for kv in env.iter().rev() {
        if kv.contains(&0) {
            err = Some("exec: environment variable contains NUL".to_string());
            continue;
        }
        let mut i = kv.iter().position(|&c| c == b'=').map(|p| p as isize);
        if i == Some(0) {
            // strings.Index(kv[1:], "=") + 1: 0 when there is no second `=`.
            i = Some(
                kv.get(1..)
                    .and_then(|r| r.iter().position(|&c| c == b'='))
                    .map_or(0, |p| p as isize + 1),
            );
        }
        let Some(i) = i else {
            if !kv.is_empty() {
                out.push(kv.clone());
            }
            continue;
        };
        let k = kv.get(..i as usize).unwrap_or_default();
        if !saw.insert(k) {
            continue;
        }
        out.push(kv.clone());
    }
    out.reverse();
    (out, err)
}

/// os/exec `findExecutable` on Unix: `os.Stat` succeeds, not a directory, and
/// `unix.Eaccess(file, X_OK)` (`faccessat(AT_FDCWD, file, X_OK, AT_EACCESS)`); `ENOSYS` or
/// `EPERM` fall back to the permission bits.
#[cfg(unix)]
pub fn find_executable(path: &str) -> bool {
    sys::find_executable(path)
}

/// os/exec `findExecutable` on windows (`chkStat`): `os.Stat` succeeds and it is not a
/// directory (the `PATHEXT` extensions are [`look_path`]'s business).
#[cfg(windows)]
pub fn find_executable(path: &str) -> bool {
    std::fs::metadata(path).is_ok_and(|m| !m.is_dir())
}

#[cfg(not(any(unix, windows)))]
pub fn find_executable(_path: &str) -> bool {
    false
}

/// `exec.Command(bin)` with `Env = env` (before `dedupEnv`), stdin nil, stdout captured,
/// stderr `os.Stderr`, then `Run()`. `Ok` is the stdout of a child that exited with status 0.
///
/// `bin` must contain a `/` (a bare name goes through `exec.LookPath` again in Go, which the
/// caller handles). windows: `CreateProcessW` through [`run_spec`]'s runner.
pub fn run_capture_stdout(bin: &str, env: &[EnvEntry]) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        sys::run(bin, env)
    }
    #[cfg(windows)]
    {
        // windows: `os.StartProcess` = `CreateProcessW` (`win.rs`), stdin `NUL`, stdout a
        // pipe, stderr the process's own.
        let argv = vec![bin.as_bytes().to_vec()];
        let spec = Spec {
            path: bin.as_bytes(),
            argv: &argv,
            env,
            stdin: Stdin::Null,
            stdout: Stdout::Capture,
            stderr: Stderr::Inherit,
            timeout: None,
        };
        match win::run_spec(&spec) {
            Ok(f) => match f.wait_error() {
                Some(t) => Err(Error::Go(t)),
                None => Ok(f.stdout),
            },
            Err(StartError::Go(t)) => Err(Error::Go(t)),
            Err(StartError::Errno(n)) => {
                let t =
                    gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"));
                Err(Error::Go(format!("fork/exec {bin}: {t}")))
            }
            Err(StartError::Internal(r)) => Err(Error::Internal(r)),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (bin, env);
        Err(Error::Internal("processes on this platform".into()))
    }
}

/// Why [`run_inherit`] did not start the child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// `Start` fails with this text (`exec: environment variable contains NUL`).
    Go(String),
    /// `os.StartProcess` failed with this errno: Go's error is the `*PathError`
    /// `fork/exec <bin>: <errno text>` (`gosys::errno::errno_text`).
    Errno(i32),
    /// Only on a platform without processes (not unix or windows); nothing was started.
    Internal(String),
}

/// `exec.Command(bin, args...)` with `Env = env` (before `dedupEnv`) and `Stdin`, `Stdout`,
/// `Stderr` set to `os.Stdin`, `os.Stdout`, `os.Stderr` (fds 0, 1 and 2 passed as they are,
/// close-on-exec cleared), then `Run()`: the child's wait status. This is how tbls runs an
/// external subcommand `tbls-<name>` (`cmd/root.go`). argv is `[bin, args...]`; the
/// environment keeps Go's order (`std::process::Command` sorts it). Arguments are Go's bytes.
///
/// `bin` must contain a `/` (a bare name goes through `exec.LookPath` again in Go, which the
/// caller handles).
pub fn run_inherit(
    bin: &[u8],
    args: &[Vec<u8>],
    env: &[EnvEntry],
) -> std::result::Result<gosys::process::Wait, StartError> {
    #[cfg(unix)]
    {
        sys::run_inherit(bin, args, env)
    }
    #[cfg(windows)]
    {
        // windows: `CreateProcessW` with the standard handles inherited (`win.rs`).
        let mut argv = vec![bin.to_vec()];
        argv.extend(args.iter().cloned());
        let spec = Spec {
            path: bin,
            argv: &argv,
            env,
            stdin: Stdin::Inherit,
            stdout: Stdout::Inherit,
            stderr: Stderr::Inherit,
            timeout: None,
        };
        win::run_spec(&spec).map(|f| f.wait)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (bin, args, env);
        Err(StartError::Internal("processes on this platform".into()))
    }
}

/// Go 1.27.3 `exec.LookPath(file)` on Unix with `PATH` = `path_env`: `(path, err)` as Go
/// returns them (`err` is `(*exec.Error).Error()`). A name with `/` is checked as it is; a
/// match in a relative `PATH` entry is returned together with the `ErrDot` error
/// (`GODEBUG=execerrdot=0` is ignored, D6).
#[cfg(unix)]
pub fn look_path(file: &str, path_env: &str) -> (String, Option<String>) {
    let q = gojson::quote::quote(file).unwrap_or_else(|| format!("{file:?}"));
    if file.contains('/') {
        return match sys::find_executable_err(file) {
            None => (file.to_string(), None),
            Some(e) => (String::new(), Some(format!("exec: {q}: {e}"))),
        };
    }
    if !path_env.is_empty() {
        for dir in path_env.split(':') {
            let dir = if dir.is_empty() { "." } else { dir };
            let path = gosys::filepath::join(&[dir, file]);
            if sys::find_executable_err(&path).is_none() {
                if !path.starts_with('/') {
                    let e = format!(
                        "exec: {q}: cannot run executable found relative to current directory"
                    );
                    return (path, Some(e));
                }
                return (path, None);
            }
        }
    }
    (
        String::new(),
        Some(format!("exec: {q}: executable file not found in $PATH")),
    )
}

/// `exec.LookPath(file)` on Windows, modelled on `safeexec.LookPath` (`PATHEXT`, lowercased,
/// a missing dot added, `.com;.exe;.bat;.cmd` when unset; a name with `:`, `\` or `/` tried
/// directly, else each `PATH` entry). os/exec's own lookup also tries the current directory
/// (returning `ErrDot`); that difference is listed in the README.
#[cfg(windows)]
pub fn look_path(file: &str, path_env: &str) -> (String, Option<String>) {
    use gosys::filepath::Windows;
    let q = gojson::quote::quote(file).unwrap_or_else(|| format!("{file:?}"));
    let x = std::env::var("PATHEXT").unwrap_or_default();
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
            .is_some_and(|i| f.rfind([':', '\\', '/']).is_none_or(|j| j < i));
        if has_ext && chk_stat(f) {
            return Some(f.to_string());
        }
        exts.iter().map(|e| format!("{f}{e}")).find(|c| chk_stat(c))
    };
    if file.contains([':', '\\', '/']) {
        return match find(file) {
            Some(f) => (f, None),
            None => (
                String::new(),
                Some(format!("exec: {q}: file does not exist")),
            ),
        };
    }
    match Windows
        .split_list(path_env)
        .iter()
        .find_map(|dir| find(&Windows.join(&[dir, file])))
    {
        Some(f) => (f, None),
        None => (
            String::new(),
            Some(format!("exec: {q}: executable file not found in %PATH%")),
        ),
    }
}

/// `safeexec.LookPath(file)`: [`look_path`] with a match in a relative `PATH` entry accepted
/// (safeexec drops `exec.ErrDot`). `None` is any other lookup error.
pub fn safeexec_look_path(file: &str, path_env: &str) -> Option<String> {
    #[cfg(any(unix, windows))]
    {
        let (p, err) = look_path(file, path_env);
        match err {
            None => Some(p),
            Some(e) if e.ends_with("cannot run executable found relative to current directory") => {
                Some(p)
            }
            Some(_) => None,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, path_env);
        None
    }
}

/// `exec.Command(name, ...)`'s path resolution: a name that is its own base name goes through
/// [`look_path`] (`Ok(path)` or `Err(Cmd.Err text)`); any other name is used as it is.
pub fn command_path(name: &str, path_env: &str) -> Result<String> {
    let base_is_name = if cfg!(windows) {
        !name.contains([':', '\\', '/'])
    } else {
        !name.contains('/') && !name.is_empty()
    };
    if !base_is_name {
        return Ok(name.to_string());
    }
    #[cfg(any(unix, windows))]
    {
        match look_path(name, path_env) {
            (p, None) => Ok(p),
            (_, Some(e)) => Err(Error::Go(e)),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path_env;
        Err(Error::Internal("processes on this platform".into()))
    }
}

/// What the child's stdin is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stdin {
    /// `Cmd.Stdin == nil`: `/dev/null`.
    Null,
    /// `Cmd.Stdin = os.Stdin`: fd 0 passed through.
    Inherit,
}

/// What the child's stdout is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stdout {
    /// A buffer: a pipe read to EOF ([`Finished::stdout`]).
    Capture,
    /// `Cmd.Stdout = os.Stdout`: fd 1 passed through.
    Inherit,
}

/// What the child's stderr is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stderr {
    /// `Cmd.Stderr = os.Stderr`: fd 2 passed through.
    Inherit,
    /// A buffer (`Cmd.Output()` with `Stderr == nil`, or a `bytes.Buffer`): a second pipe.
    Capture,
}

/// `exec.CommandContext(ctx, name, args...)` with its `Path` already resolved (the caller ran
/// [`look_path`] for a bare name, as `exec.Command` does).
#[derive(Debug, Clone)]
pub struct Spec<'a> {
    /// `Cmd.Path` (contains `/` on Unix).
    pub path: &'a [u8],
    /// `Cmd.Args`: argv including argv[0] (the name as given to `exec.Command`).
    pub argv: &'a [Vec<u8>],
    /// `Cmd.Env` before `dedupEnv`.
    pub env: &'a [EnvEntry],
    pub stdin: Stdin,
    pub stdout: Stdout,
    pub stderr: Stderr,
    /// The context deadline: when it passes before the child exits, the child is killed
    /// (`Cmd.Cancel` = `Process.Kill`, SIGKILL).
    pub timeout: Option<std::time::Duration>,
}

/// A child that was started and waited for (`Wait` also waited for EOF on the pipes, as Go
/// does without `WaitDelay`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    pub wait: gosys::process::Wait,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The deadline passed and the kill was sent (`ctx.Err()` is then reported for a child
    /// that still exited with status 0).
    pub killed: bool,
    /// The deadline had passed when `Wait` returned (`<-ctx.Done()` is ready).
    pub deadline_passed: bool,
}

impl Finished {
    /// The error `Cmd.Wait` returns: `nil`, `(*ExitError).Error()` (the `ProcessState`
    /// text), or `context deadline exceeded` for a killed child that exited 0.
    pub fn wait_error(&self) -> Option<String> {
        if self.wait != gosys::process::Wait::Exited(0) {
            let (goos, goarch) = gosys::platform()?;
            return Some(gosys::process::process_state_text_for(
                goos, goarch, self.wait,
            ));
        }
        self.killed.then(|| "context deadline exceeded".to_string())
    }
}

/// `Cmd.Start` then `Cmd.Wait` for `spec` (see [`Spec`]): Go's child setup order (stdin,
/// stdout pipe, stderr pipe), `dedupEnv`, the signal mask and defaults of
/// [`run_capture_stdout`], and the start errors as [`StartError`].
pub fn run_spec(spec: &Spec<'_>) -> std::result::Result<Finished, StartError> {
    #[cfg(unix)]
    {
        sys::run_spec(spec)
    }
    #[cfg(windows)]
    {
        win::run_spec(spec)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = spec;
        Err(StartError::Internal("processes on this platform".into()))
    }
}

/// Go's `syscall.EscapeArg` (windows): how `exec.Command` joins `Args` into the command line.
pub fn windows_escape_arg(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".into();
    }
    let needs_backslash = s.bytes().any(|c| matches!(c, b'"' | b'\\' | b' ' | b'\t'));
    if !needs_backslash {
        return s.to_string();
    }
    let has_space = s.bytes().any(|c| c == b' ' || c == b'\t');
    let mut out = String::with_capacity(s.len() + 2);
    if has_space {
        out.push('"');
    }
    let mut slashes = 0usize;
    for c in s.chars() {
        match c {
            '\\' => {
                slashes += 1;
                out.push('\\');
            }
            '"' => {
                for _ in 0..slashes {
                    out.push('\\');
                }
                out.push('\\');
                slashes = 0;
                out.push('"');
            }
            c => {
                slashes = 0;
                out.push(c);
            }
        }
    }
    if has_space {
        for _ in 0..slashes {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

#[cfg(windows)]
mod win;

#[cfg(test)]
mod tests {
    use super::*;

    /// Wave 11 P1: a NUL in the path, an argument or the environment is Go's error, not a
    /// stop (`fork/exec <path>: invalid argument`, `exec: environment variable contains NUL`).
    #[cfg(unix)]
    #[test]
    fn nul_bytes_are_go_errors() {
        let argv = vec![b"/bin/true".to_vec(), b"a\0b".to_vec()];
        let spec = Spec {
            path: b"/bin/true",
            argv: &argv,
            env: &[],
            stdin: Stdin::Null,
            stdout: Stdout::Capture,
            stderr: Stderr::Capture,
            timeout: None,
        };
        let r = run_spec(&spec);
        assert!(
            matches!(&r, Err(StartError::Go(t)) if t == "fork/exec /bin/true: invalid argument"),
            "{r:?}"
        );
        let r = run_inherit(b"/bin/tr\0ue", &[], &[]);
        assert!(
            matches!(&r, Err(StartError::Go(t)) if t.ends_with(": invalid argument")),
            "{r:?}"
        );
    }

    fn e(s: &str) -> EnvEntry {
        s.as_bytes().to_vec()
    }

    #[test]
    fn environ_first_wins_and_setenv_in_place() {
        let startup = vec![
            e("A=1"),
            e("B=2"),
            e("A=3"),
            e("NOEQ"),
            e("=x=1"),
            e("=y=2"),
        ];
        let got = go_environ(
            &startup,
            &[("B".into(), "9".into()), ("C".into(), "4".into())],
        );
        // "=x=1" and "=y=2" both have the empty name in copyenv: the second is dropped.
        assert_eq!(
            got,
            vec![e("A=1"), e("B=9"), e("NOEQ"), e("=x=1"), e("C=4")]
        );
    }

    #[test]
    fn dedup_last_wins() {
        let env = vec![
            e("TBLS_DSN=a"),
            e("X=1"),
            e("NOEQ"),
            e("NOEQ"),
            e("TBLS_DSN=b"),
            e("=q"),
        ];
        let (got, err) = dedup_env(&env);
        assert_eq!(err, None);
        assert_eq!(
            got,
            vec![e("X=1"), e("NOEQ"), e("NOEQ"), e("TBLS_DSN=b"), e("=q")]
        );
        let (got, err) = dedup_env(&[e("A=\0"), e("B=1")]);
        assert_eq!(got, vec![e("B=1")]);
        assert_eq!(
            err.as_deref(),
            Some("exec: environment variable contains NUL")
        );
    }
}
