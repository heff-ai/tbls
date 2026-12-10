//! `(*os.ProcessState).String()` (`os/exec_posix.go`), the text of an `*exec.ExitError`.

use crate::{Goarch, Goos};

/// How a child process ended, as Go's `syscall.WaitStatus` sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// Exited with this status (windows: the 32-bit exit code).
    Exited(u32),
    /// Killed by this signal (Unix), with or without a core dump.
    Signaled(i64, bool),
}

/// `(*os.ProcessState).String()` on `goos`/`goarch`.
pub fn process_state_text_for(goos: Goos, goarch: Goarch, w: Wait) -> String {
    match w {
        Wait::Exited(code) => {
            if goos == Goos::Windows && code >= 1 << 16 {
                format!("exit status 0x{code:x}")
            } else {
                format!("exit status {code}")
            }
        }
        Wait::Signaled(sig, core) => {
            let mut s = format!(
                "signal: {}",
                crate::signal::signal_text_for(goos, goarch, sig)
            );
            if core {
                s.push_str(" (core dumped)");
            }
            s
        }
    }
}

/// The [`Wait`] of a finished child (`None` for a state Go would print differently, e.g. a
/// stopped child, which `Command::status` does not return).
pub fn wait_of(status: &std::process::ExitStatus) -> Option<Wait> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(code) = status.code() {
            return u32::try_from(code).ok().map(Wait::Exited);
        }
        status
            .signal()
            .map(|sig| Wait::Signaled(i64::from(sig), status.core_dumped()))
    }
    #[cfg(windows)]
    {
        // ExitStatus::code() is the exit code (a u32 from GetExitCodeProcess) as an i32.
        status.code().map(|c| Wait::Exited(c as u32))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = status;
        None
    }
}

/// `(*os.ProcessState).String()` for a finished child on the running platform.
pub fn process_state_text(status: &std::process::ExitStatus) -> Option<String> {
    let (goos, goarch) = crate::platform()?;
    Some(process_state_text_for(goos, goarch, wait_of(status)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        let t = |goos, w| process_state_text_for(goos, Goarch::Amd64, w);
        assert_eq!(t(Goos::Linux, Wait::Exited(3)), "exit status 3");
        assert_eq!(t(Goos::Windows, Wait::Exited(65535)), "exit status 65535");
        assert_eq!(
            t(Goos::Windows, Wait::Exited(0xc000013a)),
            "exit status 0xc000013a"
        );
        assert_eq!(t(Goos::Linux, Wait::Exited(70000)), "exit status 70000");
        assert_eq!(t(Goos::Linux, Wait::Signaled(9, false)), "signal: killed");
        assert_eq!(
            t(Goos::Darwin, Wait::Signaled(10, true)),
            "signal: bus error (core dumped)"
        );
        assert_eq!(
            t(Goos::Linux, Wait::Signaled(10, false)),
            "signal: user defined signal 1"
        );
    }
}
