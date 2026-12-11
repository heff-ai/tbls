//! [`crate::run_spec`] on Windows with `std::process` (`CreateProcessW`): the command line is
//! Go's (`syscall.EscapeArg` of each argument, joined by spaces, passed raw), the environment
//! is `Cmd.Env` after `dedupEnv`; stdin `NUL` or inherited, stdout (and stderr when captured)
//! pipes read to EOF, a kill (`TerminateProcess`) at the deadline. Not run on a Windows
//! machine here (see the README).

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

use crate::{Finished, Spec, StartError};

pub(crate) fn run_spec(spec: &Spec<'_>) -> Result<Finished, StartError> {
    // Go converts its strings to UTF-16 with `syscall.UTF16FromString`: each byte that is
    // not UTF-8 becomes U+FFFD (the lossy conversion); a NUL is EINVAL.
    let einval = || {
        let t = gosys::errno::errno_text(gosys::errno::consts::EINVAL)
            .unwrap_or_else(|| "invalid argument".into());
        StartError::Go(format!(
            "fork/exec {}: {t}",
            String::from_utf8_lossy(spec.path)
        ))
    };
    if spec.path.contains(&0) || spec.argv.iter().any(|a| a.contains(&0)) {
        return Err(einval());
    }
    let path = String::from_utf8_lossy(spec.path).into_owned();
    let mut cmd = Command::new(&path);
    for a in spec.argv.iter().skip(1) {
        cmd.raw_arg(crate::windows_escape_arg(&String::from_utf8_lossy(a)));
    }
    let (env, env_err) = crate::dedup_env(spec.env);
    if let Some(m) = env_err {
        return Err(StartError::Go(m));
    }
    cmd.env_clear();
    for kv in env {
        let kv = String::from_utf8_lossy(&kv).into_owned();
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        cmd.env(k, v);
    }
    cmd.stdin(match spec.stdin {
        crate::Stdin::Null => Stdio::null(),
        crate::Stdin::Inherit => Stdio::inherit(),
    });
    cmd.stdout(match spec.stdout {
        crate::Stdout::Capture => Stdio::piped(),
        crate::Stdout::Inherit => Stdio::inherit(),
    });
    cmd.stderr(match spec.stderr {
        crate::Stderr::Inherit => Stdio::inherit(),
        crate::Stderr::Capture => Stdio::piped(),
    });
    let deadline = spec.timeout.map(|t| std::time::Instant::now() + t);
    let mut child = cmd.spawn().map_err(|e| match e.raw_os_error() {
        Some(n) => StartError::Errno(n),
        None => einval(),
    })?;
    let read_all = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut b);
            }
            b
        })
    };
    let out_t = read_all(
        child
            .stdout
            .take()
            .map(|r| Box::new(r) as Box<dyn Read + Send>),
    );
    let err_t = read_all(
        child
            .stderr
            .take()
            .map(|r| Box::new(r) as Box<dyn Read + Send>),
    );
    let mut killed = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            // os.Process.Wait: NewSyscallError("wait", err).
            Err(e) => {
                let t = gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string());
                return Err(StartError::Go(format!("wait: {t}")));
            }
        }
        if !killed && deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            killed = child.kill().is_ok();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    // A Windows exit status always has a code (GetExitCodeProcess).
    let wait = gosys::process::Wait::Exited(status.code().unwrap_or_default() as u32);
    let deadline_passed = killed || deadline.is_some_and(|d| std::time::Instant::now() >= d);
    Ok(Finished {
        wait,
        stdout,
        stderr,
        killed,
        deadline_passed,
    })
}
