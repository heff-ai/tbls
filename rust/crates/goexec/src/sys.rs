//! The Unix side: `faccessat`, `posix_spawn`, the pipe (`pipe2` on Linux, `pipe` + `FD_CLOEXEC`
//! under a fork lock on darwin, as Go) and `waitpid`. The only `unsafe` code of
//! the crate (two libc calls nix has no safe form for: a signal set holding real-time
//! signals, and `waitpid` keeping the raw status for signals outside nix's `Signal`).
#![allow(unsafe_code)]

use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::errno::Errno;
use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags, posix_spawn};
use nix::sys::signal::SigSet;

use crate::{EnvEntry, Error, Result, StartError};

pub(crate) fn find_executable(path: &str) -> bool {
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

/// The signals the Go runtime installs its handler for at startup (`initsig`: flags set,
/// neither `_SigDefault` nor `_SigSetStack`), which `clearSignalHandlers` resets to
/// `SIG_DFL` in the child. `SIGHUP` and `SIGINT` are left out: Go keeps them ignored when
/// they were ignored at startup and handles them otherwise, so the child inherits whatever
/// tbls started with, as here.
#[cfg(target_os = "linux")]
const GO_HANDLED: &[i32] = &[
    3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 23, 24, 25, 26, 27, 28, 29, 30, 31, 35, 36,
    37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60,
    61, 62, 63, 64,
];

/// darwin's `sigtable` (`runtime/signal_darwin.go`), same rule.
#[cfg(not(target_os = "linux"))]
const GO_HANDLED: &[i32] = &[
    3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 20, 23, 24, 25, 26, 27, 28, 29, 30, 31,
];

/// [`GO_HANDLED`] as a signal set (real-time signals included, which nix's `Signal` lacks).
fn go_handled_set() -> SigSet {
    let mut raw: libc::sigset_t = *SigSet::empty().as_ref();
    for &sig in GO_HANDLED {
        // SAFETY: `raw` is an initialized sigset_t; sigaddset only writes inside it and
        // rejects numbers outside the platform's range with EINVAL (ignored: none are).
        unsafe {
            libc::sigaddset(&mut raw, sig);
        }
    }
    // SAFETY: `raw` was initialized by sigemptyset (SigSet::empty) and sigaddset.
    unsafe { SigSet::from_sigset_t_unchecked(raw) }
}

/// `waitpid(pid, &status, 0)`, retried on `EINTR`; the raw wait status.
fn wait_raw(pid: nix::unistd::Pid) -> std::result::Result<i32, Errno> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a valid out pointer for the duration of the call.
        let r = unsafe { libc::waitpid(pid.as_raw(), &mut status, 0) };
        if r == pid.as_raw() {
            return Ok(status);
        }
        match Errno::last() {
            Errno::EINTR => continue,
            e => return Err(e),
        }
    }
}

fn errno_text(e: Errno) -> Result<String> {
    Ok(gosys::errno::errno_text(e as i64).unwrap_or_else(|| format!("errno {}", e as i32)))
}

fn io_text(e: &std::io::Error) -> Result<String> {
    Ok(gosys::errno::io_errno_text(e).unwrap_or_else(|| e.to_string()))
}

fn errno_str(e: Errno) -> String {
    gosys::errno::errno_text(e as i64).unwrap_or_else(|| format!("errno {}", e as i32))
}

/// A failure while setting the child up (posix_spawn file actions or attributes, the signal
/// mask, moving a descriptor): Go meets such resource errors in `syscall.forkExec`, and
/// `os.StartProcess` reports them as `&PathError{Op: "fork/exec", Path: path, Err: errno}`.
fn setup_text(path: &[u8], e: Errno) -> String {
    format!(
        "fork/exec {}: {}",
        String::from_utf8_lossy(path),
        errno_str(e)
    )
}

/// [`setup_text`] of a `std::io::Error`.
fn setup_io_text(path: &[u8], e: &std::io::Error) -> String {
    let t = gosys::errno::io_errno_text(e).unwrap_or_else(|| e.to_string());
    format!("fork/exec {}: {t}", String::from_utf8_lossy(path))
}

/// `os.StartProcess` with a NUL in the path or an argument (`syscall.BytePtrFromString`):
/// `fork/exec <path>: invalid argument`.
fn nul_text(path: &[u8]) -> String {
    let einval = errno_str(Errno::EINVAL);
    format!("fork/exec {}: {einval}", String::from_utf8_lossy(path))
}

/// `os.Process.Wait`'s error: `NewSyscallError("wait", errno)`.
fn wait_text(e: Errno) -> String {
    format!("wait: {}", errno_str(e))
}

/// Go's `exec.Cmd` with a NUL in an environment entry (`Cmd.environ`).
const ENV_NUL: &str = "exec: environment variable contains NUL";

/// Moves `fd` to a number of at least 3 (`F_DUPFD_CLOEXEC`), so that the dup2 actions onto
/// 0 and 1 cannot overwrite a source; Go's child does the same shuffle (`nextfd`).
fn above_stdio(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        Ok(fd)
    } else {
        fd.try_clone()
    }
}

/// Go's `syscall.ForkLock`: `os.Pipe` on darwin holds it for reading between `pipe` and
/// marking both ends close-on-exec, and the spawn holds it for writing, so a child started by
/// another thread of this crate never inherits a pipe end. (Rust's `std::process` does not
/// take it; nothing else in tbls starts a process while an external driver runs.)
static FORK_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// `os.Pipe` (`os/pipe2_unix.go`): `pipe2(O_CLOEXEC)`, failing as `pipe2: <errno>`.
#[cfg(not(target_vendor = "apple"))]
fn os_pipe() -> Result<(OwnedFd, OwnedFd)> {
    nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
        .map_err(|e| errno_text(e).map_or_else(|u| u, |t| Error::Go(format!("pipe2: {t}"))))
}

/// `os.Pipe` on darwin (`os/pipe_unix.go`, which has no `pipe2`): under `ForkLock.RLock`,
/// `pipe`, failing as `pipe: <errno>` (`NewSyscallError("pipe", e)`), then
/// `syscall.CloseOnExec` (`fcntl(F_SETFD, FD_CLOEXEC)`, errors ignored) on both ends.
#[cfg(target_vendor = "apple")]
fn os_pipe() -> Result<(OwnedFd, OwnedFd)> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    let _fork = FORK_LOCK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (r, w) = nix::unistd::pipe()
        .map_err(|e| errno_text(e).map_or_else(|u| u, |t| Error::Go(format!("pipe: {t}"))))?;
    for fd in [&r, &w] {
        let _ = fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
    }
    Ok((r, w))
}

pub(crate) fn run(bin: &str, env: &[EnvEntry]) -> Result<Vec<u8>> {
    // Every Unix tbls is built for has Go's tables (linux, darwin).
    let (goos, goarch) = gosys::platform().unwrap_or((gosys::Goos::Linux, gosys::Goarch::Amd64));
    // The callers resolve a bare name first (exec.LookPath), as exec.Command does.
    debug_assert!(
        bin.contains('/'),
        "goexec::run needs a path, not a bare name"
    );
    // childStdin: os.Open(os.DevNull).
    let devnull = std::fs::File::open("/dev/null").map_err(|e| {
        io_text(&e).map_or_else(|u| u, |t| Error::Go(format!("open /dev/null: {t}")))
    })?;
    // childStdout: os.Pipe.
    let (r, w) = os_pipe()?;
    // environ: dedupEnv.
    let (env, env_err) = crate::dedup_env(env);
    if let Some(m) = env_err {
        return Err(Error::Go(m));
    }
    let setup = |_what: &str, e: Errno| Error::Go(setup_text(bin.as_bytes(), e));
    let devnull: OwnedFd =
        above_stdio(devnull.into()).map_err(|e| Error::Go(setup_io_text(bin.as_bytes(), &e)))?;
    let w = above_stdio(w).map_err(|e| Error::Go(setup_io_text(bin.as_bytes(), &e)))?;

    let mut actions = PosixSpawnFileActions::init().map_err(|e| setup("file actions", e))?;
    actions
        .add_dup2(devnull.as_raw_fd(), 0)
        .and_then(|()| actions.add_dup2(w.as_raw_fd(), 1))
        // fd[2] == 2: Go clears close-on-exec (posix_spawn does the same for equal fds).
        .and_then(|()| actions.add_dup2(2, 2))
        .map_err(|e| setup("file actions", e))?;
    let mut attr = PosixSpawnAttr::init().map_err(|e| setup("spawn attr", e))?;
    let mask = SigSet::thread_get_mask().map_err(|e| setup("sigprocmask", e))?;
    attr.set_sigmask(&mask)
        .and_then(|()| attr.set_sigdefault(&go_handled_set()))
        .and_then(|()| {
            attr.set_flags(
                PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF,
            )
        })
        .map_err(|e| setup("spawn attr", e))?;

    let argv0 = CString::new(bin).map_err(|_| Error::Go(nul_text(bin.as_bytes())))?;
    let envp: Vec<CString> = env
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::Go(ENV_NUL.into()))?;
    // syscall.forkExec holds ForkLock for writing around the fork.
    let spawned = {
        let _fork = FORK_LOCK
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        posix_spawn(bin, &actions, &attr, std::slice::from_ref(&argv0), &envp)
    };
    let pid = match spawned {
        Ok(pid) => pid,
        Err(e) => {
            // os.StartProcess: &PathError{Op: "fork/exec", Path: name, Err: errno}.
            return Err(Error::Go(format!("fork/exec {bin}: {}", errno_text(e)?)));
        }
    };
    drop(w);
    drop(devnull);
    let mut stdout = Vec::new();
    let read = std::fs::File::from(r).read_to_end(&mut stdout);
    let status = wait_raw(pid).map_err(|e| Error::Go(wait_text(e)))?;
    let wait = wait_of(status);
    if wait != gosys::process::Wait::Exited(0) {
        return Err(Error::Go(gosys::process::process_state_text_for(
            goos, goarch, wait,
        )));
    }
    // A failed copy is reported after the exit status (`Wait`: copyError, the read of the
    // pipe `|0`: `read |0: <errno>`).
    if let Err(e) = read {
        return Err(Error::Go(format!("read |0: {}", io_text(&e)?)));
    }
    Ok(stdout)
}

/// [`crate::run_inherit`] on Unix: `posix_spawn` with fds 0, 1 and 2 passed through
/// (`dup2(i, i)` clears close-on-exec, as Go's child does for `fd[i] == i`), the same signal
/// mask and defaults as [`run`], then `waitpid`.
pub(crate) fn run_inherit(
    bin: &[u8],
    args: &[Vec<u8>],
    env: &[EnvEntry],
) -> std::result::Result<gosys::process::Wait, StartError> {
    let setup = |_what: &str, e: Errno| StartError::Go(setup_text(bin, e));
    // The callers resolve a bare name first (exec.LookPath), as exec.Command does.
    debug_assert!(bin.contains(&b'/'), "goexec::run_inherit needs a path");
    // environ: dedupEnv.
    let (env, env_err) = crate::dedup_env(env);
    if let Some(m) = env_err {
        return Err(StartError::Go(m));
    }
    let mut actions = PosixSpawnFileActions::init().map_err(|e| setup("file actions", e))?;
    for fd in 0..3 {
        actions
            .add_dup2(fd, fd)
            .map_err(|e| setup("file actions", e))?;
    }
    let mut attr = PosixSpawnAttr::init().map_err(|e| setup("spawn attr", e))?;
    let mask = SigSet::thread_get_mask().map_err(|e| setup("sigprocmask", e))?;
    attr.set_sigmask(&mask)
        .and_then(|()| attr.set_sigdefault(&go_handled_set()))
        .and_then(|()| {
            attr.set_flags(
                PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF,
            )
        })
        .map_err(|e| setup("spawn attr", e))?;
    let nul = || StartError::Go(nul_text(bin));
    let path = CString::new(bin.to_vec()).map_err(|_| nul())?;
    let mut argv = vec![path.clone()];
    for a in args {
        argv.push(CString::new(a.clone()).map_err(|_| nul())?);
    }
    let envp: Vec<CString> = env
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| StartError::Go(ENV_NUL.into()))?;
    let spawned = {
        let _fork = FORK_LOCK
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        posix_spawn(path.as_c_str(), &actions, &attr, &argv, &envp)
    };
    let pid = spawned.map_err(|e| StartError::Errno(e as i32))?;
    let status = wait_raw(pid).map_err(|e| StartError::Go(wait_text(e)))?;
    Ok(wait_of(status))
}

/// The `ProcessState` of a `waitpid` status. Without `WUNTRACED`/`WCONTINUED` a child is
/// only reported once it exited or was killed by a signal.
fn wait_of(status: libc::c_int) -> gosys::process::Wait {
    if libc::WIFSIGNALED(status) {
        gosys::process::Wait::Signaled(i64::from(libc::WTERMSIG(status)), libc::WCOREDUMP(status))
    } else {
        gosys::process::Wait::Exited(libc::WEXITSTATUS(status) as u32)
    }
}

/// os/exec `findExecutable` with its error text (`None` = executable): the `os.Stat`
/// `*PathError`, `is a directory`, the `faccessat` errno, or `permission denied`.
pub(crate) fn find_executable_err(path: &str) -> Option<String> {
    use nix::fcntl::{AT_FDCWD, AtFlags};
    use nix::unistd::{AccessFlags, faccessat};
    use std::os::unix::fs::PermissionsExt;
    let text =
        |n: i32| gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"));
    let md = match std::fs::metadata(path) {
        Ok(md) => md,
        Err(e) => {
            let t = gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string());
            return Some(gosys::oserror::path_error_text("stat", path, &t));
        }
    };
    if md.is_dir() {
        return Some(text(libc::EISDIR));
    }
    match faccessat(AT_FDCWD, path, AccessFlags::X_OK, AtFlags::AT_EACCESS) {
        Ok(()) => None,
        Err(Errno::ENOSYS | Errno::EPERM) => {
            (md.permissions().mode() & 0o111 == 0).then(|| "permission denied".to_string())
        }
        Err(e) => Some(text(e as i32)),
    }
}

/// `waitid(P_PID, pid, WEXITED | WNOWAIT)`: blocks until the child has terminated without
/// reaping it (so that a kill racing with the exit never hits a reused pid).
fn wait_exited_nowait(pid: nix::unistd::Pid) -> std::result::Result<(), Errno> {
    loop {
        // SAFETY: an all-zero siginfo_t is a valid out buffer for waitid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid out pointer for the duration of the call.
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid.as_raw() as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if r == 0 {
            return Ok(());
        }
        match Errno::last() {
            Errno::EINTR => continue,
            e => return Err(e),
        }
    }
}

/// [`crate::run_spec`] on Unix.
pub(crate) fn run_spec(spec: &crate::Spec<'_>) -> std::result::Result<crate::Finished, StartError> {
    use std::sync::{Arc, Condvar, Mutex};
    let setup = |_what: &str, e: Errno| StartError::Go(setup_text(spec.path, e));
    let go = |r: Result<String>| match r {
        Ok(t) => StartError::Go(t),
        Err(Error::Go(t)) => StartError::Go(t),
        Err(Error::Unsupported(u)) => StartError::Go(u),
    };
    // The callers resolve a bare name first (exec.LookPath), as exec.Command does.
    debug_assert!(
        spec.path.is_empty() || spec.path.contains(&b'/'),
        "goexec::run_spec needs a path"
    );
    let dup_err = |e: std::io::Error| StartError::Go(setup_io_text(spec.path, &e));
    let deadline = spec.timeout.map(|t| std::time::Instant::now() + t);
    // childStdin.
    let devnull: Option<OwnedFd> = match spec.stdin {
        crate::Stdin::Null => {
            let f = std::fs::File::open("/dev/null")
                .map_err(|e| go(io_text(&e).map(|t| format!("open /dev/null: {t}"))))?;
            Some(above_stdio(f.into()).map_err(dup_err)?)
        }
        crate::Stdin::Inherit => None,
    };
    // childStdout, childStderr.
    let pipe = || -> std::result::Result<(OwnedFd, OwnedFd), StartError> {
        let (r, w) = os_pipe().map_err(|e| go(Err(e)))?;
        let w = above_stdio(w).map_err(dup_err)?;
        Ok((r, w))
    };
    let out_pipe = match spec.stdout {
        crate::Stdout::Capture => Some(pipe()?),
        crate::Stdout::Inherit => None,
    };
    let err_pipe = match spec.stderr {
        crate::Stderr::Capture => Some(pipe()?),
        crate::Stderr::Inherit => None,
    };
    let (env, env_err) = crate::dedup_env(spec.env);
    if let Some(m) = env_err {
        return Err(StartError::Go(m));
    }
    let mut actions = PosixSpawnFileActions::init().map_err(|e| setup("file actions", e))?;
    match &devnull {
        Some(fd) => actions.add_dup2(fd.as_raw_fd(), 0),
        None => actions.add_dup2(0, 0),
    }
    .and_then(|()| match &out_pipe {
        Some((_, w)) => actions.add_dup2(w.as_raw_fd(), 1),
        None => actions.add_dup2(1, 1),
    })
    .and_then(|()| match &err_pipe {
        Some((_, w)) => actions.add_dup2(w.as_raw_fd(), 2),
        None => actions.add_dup2(2, 2),
    })
    .map_err(|e| setup("file actions", e))?;
    let mut attr = PosixSpawnAttr::init().map_err(|e| setup("spawn attr", e))?;
    let mask = SigSet::thread_get_mask().map_err(|e| setup("sigprocmask", e))?;
    attr.set_sigmask(&mask)
        .and_then(|()| attr.set_sigdefault(&go_handled_set()))
        .and_then(|()| {
            attr.set_flags(
                PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF,
            )
        })
        .map_err(|e| setup("spawn attr", e))?;
    let nul = || StartError::Go(nul_text(spec.path));
    let path = CString::new(spec.path.to_vec()).map_err(|_| nul())?;
    let argv: Vec<CString> = spec
        .argv
        .iter()
        .map(|a| CString::new(a.clone()).map_err(|_| nul()))
        .collect::<std::result::Result<_, _>>()?;
    let envp: Vec<CString> = env
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| StartError::Go(ENV_NUL.into()))?;
    let spawned = {
        let _fork = FORK_LOCK
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        posix_spawn(path.as_c_str(), &actions, &attr, &argv, &envp)
    };
    let out_r = out_pipe.map(|(r, w)| {
        drop(w);
        r
    });
    let err_r = err_pipe.map(|(r, w)| {
        drop(w);
        r
    });
    drop(devnull);
    let pid = spawned.map_err(|e| StartError::Errno(e as i32))?;
    // The readers (Go's copying goroutines).
    let read_all = |fd: OwnedFd| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = std::fs::File::from(fd).read_to_end(&mut b);
            b
        })
    };
    let out_t = out_r.map(read_all);
    let err_t = err_r.map(read_all);
    // watchCtx: kill at the deadline unless the child has exited.
    let state = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let watcher = deadline.map(|deadline| {
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let (lock, cv) = &*state;
            let mut g = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if g.0 {
                    return;
                }
                let now = std::time::Instant::now();
                if now >= deadline {
                    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
                    g.1 = true;
                    return;
                }
                g = cv
                    .wait_timeout(g, deadline - now)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
        })
    });
    let waited = wait_exited_nowait(pid);
    let killed = {
        let (lock, cv) = &*state;
        let mut g = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.0 = true;
        cv.notify_all();
        g.1
    };
    if let Some(w) = watcher {
        let _ = w.join();
    }
    waited.map_err(|e| StartError::Go(wait_text(e)))?;
    let status = wait_raw(pid).map_err(|e| StartError::Go(wait_text(e)))?;
    let stdout = out_t
        .map(|t| t.join().unwrap_or_default())
        .unwrap_or_default();
    let stderr = err_t
        .map(|t| t.join().unwrap_or_default())
        .unwrap_or_default();
    let deadline_passed = deadline.is_some_and(|d| std::time::Instant::now() >= d);
    let wait = wait_of(status);
    Ok(crate::Finished {
        wait,
        stdout,
        stderr,
        killed,
        deadline_passed: deadline_passed || killed,
    })
}
