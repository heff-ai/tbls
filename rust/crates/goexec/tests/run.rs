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
