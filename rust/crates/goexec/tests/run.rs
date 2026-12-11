//! Runs real children through `run_capture_stdout` (Linux): environment order and bytes,
//! stdin, argv, exit and signal texts, start errors. The texts against Go are proved end to
//! end in `cmd-rs/tests/probes/extdriver_e2e.py`.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;

fn script(dir: &std::path::Path, name: &str, body: &str, mode: u32) -> String {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.to_string_lossy().into_owned()
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("goexec-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn environment_argv_stdin() {
    let d = tmp("env");
    let bin = script(
        &d,
        "drv",
        "#!/bin/sh\ncat /proc/$$/environ; printf '|%s|' \"$0\"; cat; readlink /proc/$$/fd/0\n",
        0o755,
    );
    let env: Vec<Vec<u8>> = vec![
        b"Z=1".to_vec(),
        b"A=\xff".to_vec(),
        b"NOEQ".to_vec(),
        b"Z=2".to_vec(),
    ];
    let out = goexec::run_capture_stdout(&bin, &env).unwrap();
    let want = format!("A=\u{0}NOEQ\u{0}Z=2\u{0}|{bin}|/dev/null\n");
    let mut want = want.into_bytes();
    // A's value is the raw byte 0xff.
    want.splice(2..2, [0xffu8]);
    assert_eq!(out, want);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn failures() {
    let d = tmp("fail");
    let run = |body: &str, mode: u32, name: &str| {
        let bin = script(&d, name, body, mode);
        (bin.clone(), goexec::run_capture_stdout(&bin, &[]))
    };
    let go = |s: &str| Err(goexec::Error::Go(s.to_string()));
    assert_eq!(
        run("#!/bin/sh\nexit 3\n", 0o755, "e3").1,
        go("exit status 3")
    );
    assert_eq!(
        run("#!/bin/sh\nkill -9 $$\n", 0o755, "k9").1,
        go("signal: killed")
    );
    assert_eq!(
        run("#!/bin/sh\nkill -USR1 $$\n", 0o755, "u1").1,
        go("signal: user defined signal 1")
    );
    assert_eq!(
        run("#!/bin/sh\nkill -40 $$\n", 0o755, "rt").1,
        go("signal: signal 40")
    );
    let (bin, r) = run("echo hi\n", 0o755, "noexec");
    assert_eq!(r, go(&format!("fork/exec {bin}: exec format error")));
    let (bin, r) = run("#!/nonexistent\n", 0o755, "badinterp");
    assert_eq!(
        r,
        go(&format!("fork/exec {bin}: no such file or directory"))
    );
    assert_eq!(
        goexec::run_capture_stdout("/bin/true", &[b"A=\0".to_vec()]),
        go("exec: environment variable contains NUL")
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn run_inherit_order_bytes_and_status() {
    let d = tmp("inherit");
    let out = d.join("out");
    let bin = script(
        &d,
        "sub",
        &format!(
            "#!/bin/sh\n{{ cat /proc/$$/environ; printf '|'; cat /proc/$$/cmdline; }} > {}\nexit 4\n",
            out.display()
        ),
        0o755,
    );
    let env: Vec<Vec<u8>> = vec![b"Z=1".to_vec(), b"A=\xff".to_vec(), b"Z=2".to_vec()];
    let args = vec![b"a\xfe".to_vec(), b"--x=\xc0\xaf".to_vec()];
    let w = goexec::run_inherit(bin.as_bytes(), &args, &env).unwrap();
    assert_eq!(w, gosys::process::Wait::Exited(4));
    let got = std::fs::read(&out).unwrap();
    // dedupEnv: Z's last value wins in its position; argv as given (sh adds itself first).
    let want: Vec<u8> = [
        b"A=\xff\0Z=2\0|/bin/sh\0".as_slice(),
        bin.as_bytes(),
        b"\0a\xfe\0--x=\xc0\xaf\0",
    ]
    .concat();
    assert_eq!(got, want);
    let noexec = script(&d, "noexec", "echo hi\n", 0o755);
    assert_eq!(
        goexec::run_inherit(noexec.as_bytes(), &[], &[]),
        Err(goexec::StartError::Errno(libc_enoexec()))
    );
    assert_eq!(
        goexec::run_inherit(b"/bin/true", &[], &[b"A=\0".to_vec()]),
        Err(goexec::StartError::Go(
            "exec: environment variable contains NUL".into()
        ))
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// ENOEXEC on Linux.
fn libc_enoexec() -> i32 {
    8
}

#[test]
fn run_spec_argv0_stderr_timeout_lookpath() {
    let d = tmp("spec");
    let bin = script(
        &d,
        "tool",
        "#!/bin/sh\nprintf '%s|' \"$0\" \"$@\"; echo err >&2; exit 3\n",
        0o755,
    );
    let argv = vec![b"tool".to_vec(), b"a b".to_vec(), b"".to_vec()];
    let f = goexec::run_spec(&goexec::Spec {
        path: bin.as_bytes(),
        argv: &argv,
        env: &[],
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Capture,
        timeout: None,
    })
    .unwrap();
    assert_eq!(f.stdout, format!("{bin}|a b||").into_bytes());
    assert_eq!(f.stderr, b"err\n");
    assert_eq!(f.wait_error().as_deref(), Some("exit status 3"));
    // The deadline kills the child: `signal: killed`.
    let slow = script(&d, "slow", "#!/bin/sh\nexec sleep 5\n", 0o755);
    let f = goexec::run_spec(&goexec::Spec {
        path: slow.as_bytes(),
        argv: &[b"slow".to_vec()],
        env: &[],
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Inherit,
        timeout: Some(std::time::Duration::from_millis(200)),
    })
    .unwrap();
    assert!(f.killed && f.deadline_passed);
    assert_eq!(f.wait_error().as_deref(), Some("signal: killed"));
    // exec.LookPath.
    let path = format!("/nonexistent:{}", d.display());
    assert_eq!(
        goexec::look_path("tool", &path),
        (format!("{}/tool", d.display()), None)
    );
    assert_eq!(
        goexec::look_path("nope", &path).1.as_deref(),
        Some("exec: \"nope\": executable file not found in $PATH")
    );
    std::env::set_current_dir(&d).unwrap();
    assert_eq!(
        goexec::look_path("tool", ":/nonexistent"),
        (
            "tool".to_string(),
            Some(
                "exec: \"tool\": cannot run executable found relative to current directory".into()
            )
        )
    );
    assert_eq!(
        goexec::look_path("./missing", "").1.as_deref(),
        Some("exec: \"./missing\": stat ./missing: no such file or directory")
    );
    let _ = std::fs::remove_dir_all(&d);
}
