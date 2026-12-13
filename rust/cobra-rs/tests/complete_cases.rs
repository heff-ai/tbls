//! Replays `tests/fixtures/complete_cases.json` (cobra's `__complete` protocol as the Go tbls
//! answered it, recorded by `tests/complete/record.py record ./tbls`) through `cobra-rs-probe`,
//! in the same layout: `PATH` directories holding `tbls-*` executables (one of them answers
//! `__complete` itself), names that are not UTF-8 or hold a newline, directories, symlinks.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/complete_cases.json"
);

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A recorded byte string: a JSON string, or `{"hex": ...}` when it is not UTF-8.
fn bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Object(o) => Some(hex(o["hex"].as_str().unwrap())),
        _ => panic!("{v}"),
    }
}

#[cfg(unix)]
fn build(root: &Path, layout: &[Value]) {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    for e in layout {
        let rel = match e.get("path_hex") {
            Some(h) => hex(h.as_str().unwrap()),
            None => e["path"].as_str().unwrap().as_bytes().to_vec(),
        };
        let p = root.join(OsStr::from_bytes(&rel));
        match e["kind"].as_str().unwrap() {
            "dir" => std::fs::create_dir_all(&p).unwrap(),
            "symlink" => std::os::unix::fs::symlink(e["target"].as_str().unwrap(), &p).unwrap(),
            _ => {
                std::fs::write(&p, e["content"].as_str().unwrap()).unwrap();
                let mode = e["mode"].as_u64().unwrap() as u32;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn recorded_go_completions() {
    let fx: Value = serde_json::from_slice(&std::fs::read(FIXTURE).unwrap()).unwrap();
    let base: PathBuf =
        std::env::temp_dir().join(format!("cobra-rs-complete-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    build(&base, fx["layout"].as_array().unwrap());
    let root = base.display().to_string();
    let work = base.join("work");
    let log = work.join("dbg.log");
    let (mut identical, mut declined) = (0, 0);
    let mut failures = Vec::new();
    for case in fx["cases"].as_array().unwrap() {
        let _ = std::fs::remove_file(&log);
        let args: Vec<&str> = case["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cobra-rs-probe"));
        cmd.args(&args)
            .current_dir(&work)
            .env_clear()
            .env("HOME", &root)
            .env("LANG", "C")
            .stdin(Stdio::null());
        if let Some(p) = fx["paths"][case["path"].as_str().unwrap()].as_str() {
            cmd.env("PATH", p.replace("$R", &root));
        }
        for (k, v) in case["env"].as_object().unwrap() {
            cmd.env(k, v.as_str().unwrap());
        }
        let out = cmd.output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        if code == 100 && out.stderr.starts_with(b"INTERNAL") {
            declined += 1;
            continue;
        }
        // D6: GODEBUG is ignored, so the answer is Go's with GODEBUG unset (the case's twin
        // without it, `go_unset`).
        let go_index = case
            .get("go_unset")
            .unwrap_or(&case["go"])
            .as_u64()
            .unwrap();
        let go = &fx["results"][go_index as usize];
        let dbg = std::fs::read(&log).ok();
        // ADR-025: with DEBUG Go prints `err` + " " + its stack frames (none for cobra's own
        // errors); the port prints the line as without DEBUG and its diagnostic on stderr.
        let debug = case["env"]["DEBUG"]
            .as_str()
            .is_some_and(|v| matches!(v, "1" | "t" | "T" | "TRUE" | "true" | "True"));
        if debug && code == 1 {
            let want = bytes(&go["stdout"]).unwrap_or_default();
            let line = want.strip_suffix(b" \n").map(|l| [l, b"\n"].concat());
            if line.as_deref() == Some(out.stdout.as_slice())
                && out.stderr.starts_with(b"DEBUG: Rust diagnostic")
                && i64::from(code) == go["code"].as_i64().unwrap()
            {
                identical += 1;
                continue;
            }
        }
        if Some(out.stdout.clone()) != bytes(&go["stdout"])
            || Some(out.stderr.clone()) != bytes(&go["stderr"])
            || i64::from(code) != go["code"].as_i64().unwrap()
            || dbg != bytes(&go["debug_file"])
        {
            failures.push(format!(
                "{args:?} {} {}: got {code} {:?} {:?}, want {go}",
                case["path"],
                case["env"],
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        } else {
            identical += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures[..failures.len().min(40)].join("\n")
    );
    // No declines: GODEBUG is ignored (D6); DEBUG's stack traces for `tbls __complete`
    // without arguments are ADR-025's diagnostic (above).
    assert!(
        identical > 9000 && declined == 0,
        "identical {identical}, declined {declined}"
    );
}

/// A `PATH` that is valid UTF-8 but holds U+FFFD, and one that is not UTF-8, are both
/// answered (Go: `zz\ttbls-zz`; the directories are read at `PATH`'s bytes).
#[cfg(unix)]
#[test]
fn path_with_replacement_character() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let base: PathBuf =
        std::env::temp_dir().join(format!("cobra-rs-complete-fffd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    for (dir, want) in [
        (&b"u\xef\xbf\xbd"[..], Some(&b"zz\ttbls-zz\n:4\n"[..])),
        (&b"u\xff"[..], Some(&b"zz\ttbls-zz\n:4\n"[..])),
    ] {
        let d = base.join(OsStr::from_bytes(dir));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("tbls-zz");
        std::fs::write(&p, "#!/bin/sh\nprintf 'x\\n:4\\n'\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut path = d.as_os_str().as_bytes().to_vec();
        path.extend_from_slice(b":/usr/bin:/bin");
        let out = Command::new(env!("CARGO_BIN_EXE_cobra-rs-probe"))
            .args(["__complete", "z"])
            .env_clear()
            .env("PATH", OsStr::from_bytes(&path))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        match want {
            Some(w) => {
                assert_eq!(out.stdout, w);
                assert_eq!(
                    out.stderr,
                    b"Completion ended with directive: ShellCompDirectiveNoFileComp\n"
                );
                assert_eq!(out.status.code(), Some(0));
            }
            None => assert_eq!(out.status.code(), Some(100)),
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}
