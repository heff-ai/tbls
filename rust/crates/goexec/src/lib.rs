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
    /// Not reproduced here; the caller declines (nothing was started).
    Unsupported(String),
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

#[cfg(not(unix))]
pub fn find_executable(_path: &str) -> bool {
    false
}

/// `exec.Command(bin)` with `Env = env` (before `dedupEnv`), stdin nil, stdout captured,
/// stderr `os.Stderr`, then `Run()`. `Ok` is the stdout of a child that exited with status 0.
///
/// `bin` must contain a `/` (a bare name goes through `exec.LookPath` again in Go, which the
/// caller handles).
pub fn run_capture_stdout(bin: &str, env: &[EnvEntry]) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        sys::run(bin, env)
    }
    #[cfg(not(unix))]
    {
        let _ = (bin, env);
        Err(Error::Unsupported(
            "external drivers are only run on Unix".into(),
        ))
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
    /// Not reproduced here; nothing was started.
    Unsupported(String),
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
    #[cfg(not(unix))]
    {
        let _ = (bin, args, env);
        Err(StartError::Unsupported(
            "run_inherit is only implemented on Unix".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
