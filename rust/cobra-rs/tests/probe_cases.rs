//! Replays the argv shapes recorded from the Go original (a Go probe built against
//! github.com/k1LoW/tbls with cobra v1.10.2 + pflag v1.0.9, whose doc/out/ls/lint/diff/coverage
//! `RunE` print their parsed flags as `RUN <json>`; every other output is the real tbls') through
//! `cobra-rs-probe`, in the same directory layout, `PATH` and environment.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn copy_plugins(dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(format!("{FIXTURES}/plugins")).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        if let Some(dir) = name.strip_suffix(".dir") {
            std::fs::create_dir_all(dst.join(dir)).unwrap();
            continue;
        }
        let to = dst.join(&name);
        std::fs::copy(e.path(), &to).unwrap();
        set_mode(&to, if name == "tbls-nox" { 0o644 } else { 0o755 });
    }
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, d: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(b) = std::fs::read(&p) {
                out.insert(
                    p.strip_prefix(base).unwrap().to_string_lossy().into_owned(),
                    b,
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// The layout `run.py` builds for a case: returns (work dir, environment).
fn setup(root: &Path, case: &Value) -> (PathBuf, Vec<(String, String)>) {
    let work = root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::copy(format!("{FIXTURES}/schema.json"), work.join("schema.json")).unwrap();
    std::fs::write(
        work.join("conf.yml"),
        "dsn: json://schema.json\ndocPath: docs\n",
    )
    .unwrap();
    std::fs::write(work.join("bad.yml"), "dsn: [\n").unwrap();
    for s in case["setup"].as_array().unwrap() {
        match s.as_str().unwrap() {
            "existing" => std::fs::write(
                work.join("existing.txt"),
                "old content that is longer than nothing\n".repeat(300),
            )
            .unwrap(),
            "file" => std::fs::write(work.join("file"), "x").unwrap(),
            "dir" => std::fs::create_dir_all(work.join("dir/sub")).unwrap(),
            _ => {}
        }
    }
    let r = root.display().to_string();
    let path: Option<String> = match case["mode"].as_str().unwrap() {
        "plain" => Some("/usr/bin:/bin".into()),
        "ext" => {
            copy_plugins(&root.join("plugins"));
            copy_plugins(&work.join("tbls-foo"));
            copy_plugins(&work.join("tbls-."));
            for p in ["tbls-foo/bar", "tbls-./x"] {
                std::fs::copy(format!("{FIXTURES}/plugins/tbls-foo"), work.join(p)).unwrap();
                set_mode(&work.join(p), 0o755);
            }
            Some(format!("{r}/plugins:/usr/bin:/bin"))
        }
        "ext-tmp" => {
            copy_plugins(&root.join("plugins"));
            Some(format!("{r}/plugins:/usr/bin:/bin"))
        }
        m @ ("ext-dot" | "ext-empty" | "ext-dotdot") => {
            copy_plugins(&work);
            std::fs::create_dir_all(work.join("bin")).unwrap();
            Some(
                match m {
                    "ext-dot" => ".:/usr/bin:/bin",
                    "ext-empty" => ":/usr/bin:/bin",
                    _ => "bin/..:/usr/bin:/bin",
                }
                .into(),
            )
        }
        "ext-relbin" => {
            copy_plugins(&work.join("bin"));
            Some("bin:/usr/bin:/bin".into())
        }
        "ext-nopath" => {
            copy_plugins(&root.join("plugins"));
            None
        }
        m => panic!("mode {m}"),
    };
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    env.insert("TMPDIR".into(), format!("{r}/tmp"));
    if let Some(p) = path {
        env.insert("PATH".into(), p);
    }
    for (k, v) in case["env"].as_object().unwrap() {
        env.insert(k.clone(), v.as_str().unwrap().to_string());
    }
    (work, env.into_iter().collect())
}

/// `os.CreateTemp`'s random digits (`TBLS_SCHEMA<digits>`) differ from run to run in Go too.
fn norm_tmp(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("TBLS_SCHEMA") {
        out.push_str(&rest[..i + "TBLS_SCHEMA".len()]);
        rest = rest[i + "TBLS_SCHEMA".len()..].trim_start_matches(|c: char| c.is_ascii_digit());
        out.push_str("<N>");
    }
    out.push_str(rest);
    out
}

fn stdout_value(s: &str) -> Value {
    let s = &norm_tmp(s);
    match s.strip_prefix("RUN ") {
        Some(j) => serde_json::from_str(j.trim_end()).unwrap(),
        None => Value::String(s.to_string()),
    }
}

#[test]
fn recorded_go_cases() {
    let cases: Vec<Value> =
        serde_json::from_slice(&std::fs::read(format!("{FIXTURES}/cases.json")).unwrap()).unwrap();
    let base = std::env::temp_dir().join(format!("cobra-rs-cases-{}", std::process::id()));
    let mut failures = Vec::new();
    let (mut answered, mut declined) = (0, 0);
    for (i, case) in cases.iter().enumerate() {
        let root = base.join(i.to_string());
        let _ = std::fs::remove_dir_all(&root);
        let (work, env) = setup(&root, case);
        let debug = env.iter().any(|(k, v)| {
            k.as_str() == "DEBUG"
                && matches!(v.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True")
        });
        let before = snapshot(&work);
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect();
        let mut child = Command::new(env!("CARGO_BIN_EXE_cobra-rs-probe"))
            .args(&args)
            .current_dir(&work)
            .env_clear()
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = case["stdin"].as_str().unwrap_or("").to_string();
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let r = root.display().to_string();
        let text = |b: &[u8]| String::from_utf8_lossy(b).replace(&r, "$DIR");
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        let code = out.status.code().unwrap_or(-1);
        // A case recorded as a decline may be answered once its feature is ported (the Go
        // answer is recorded for every case): it must then equal Go's.
        if code == 100 && stderr.starts_with("INTERNAL") {
            declined += 1;
            if !case["expect_decline"].as_bool().unwrap() {
                failures.push(format!("{args:?}: unexpected decline {stderr:?}"));
            }
            continue;
        }
        answered += 1;
        let after = snapshot(&work);
        let files: BTreeMap<String, String> = after
            .iter()
            .filter(|(k, v)| before.get(*k) != Some(*v))
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect();
        let want_files: BTreeMap<String, String> = case["files"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let mut tmp_left: Vec<String> = std::fs::read_dir(root.join("tmp"))
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        tmp_left.sort();
        let want_tmp: Vec<String> = case["tmp_left"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let want_stdout = case["stdout"].as_str().unwrap();
        // ADR-025: with DEBUG Go prints `err` + " " + its stack frames (none for cobra's own
        // errors); the port prints the line as without DEBUG and its diagnostic on stderr.
        if debug
            && code == 1
            && want_stdout.strip_suffix(" \n").map(|l| format!("{l}\n")) == Some(stdout.clone())
            && stderr.starts_with("DEBUG: Rust diagnostic")
            && case["stderr"].as_str() == Some("")
        {
            let _ = std::fs::remove_dir_all(&root);
            continue;
        }
        if stdout_value(&stdout) != stdout_value(want_stdout)
            || stderr != case["stderr"].as_str().unwrap()
            || i64::from(code) != case["code"].as_i64().unwrap()
            || files != want_files
            || tmp_left != want_tmp
        {
            failures.push(format!(
                "{args:?} ({}): got {code} {stdout:?} {stderr:?}, want {} {want_stdout:?} {:?}",
                case["mode"], case["code"], case["stderr"]
            ));
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(answered > 600, "answered {answered}, declined {declined}");
}
