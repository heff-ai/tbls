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
    let path = String::from_utf8(spec.path.to_vec())
        .map_err(|_| StartError::Unsupported("a non-UTF-8 path".into()))?;
    let mut cmd = Command::new(&path);
    for a in spec.argv.iter().skip(1) {
        let a = std::str::from_utf8(a)
            .map_err(|_| StartError::Unsupported("a non-UTF-8 argument".into()))?;
        cmd.raw_arg(crate::windows_escape_arg(a));
    }
    let (env, env_err) = crate::dedup_env(spec.env);
    if let Some(m) = env_err {
        return Err(StartError::Go(m));
    }
    cmd.env_clear();
    for kv in env {
        let kv = String::from_utf8(kv)
            .map_err(|_| StartError::Unsupported("a non-UTF-8 environment entry".into()))?;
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
        None => StartError::Unsupported(format!("CreateProcess: {e}")),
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
            Err(e) => return Err(StartError::Unsupported(format!("wait: {e}"))),
        }
        if !killed && deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            killed = child.kill().is_ok();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    let wait = status
        .code()
        .map(|c| gosys::process::Wait::Exited(c as u32))
        .ok_or_else(|| StartError::Unsupported("an exit status without a code".into()))?;
    let deadline_passed = killed || deadline.is_some_and(|d| std::time::Instant::now() >= d);
    Ok(Finished {
        wait,
        stdout,
        stderr,
        killed,
        deadline_passed,
    })
}
