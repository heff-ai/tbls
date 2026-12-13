//! The recorded CLI cases (`rust/app-cases/`) cobra-rs answers on its own: same stdout, stderr,
//! exit code and written files. (The other recorded cases reach a subcommand's `RunE`.)

use std::path::Path;
use std::process::Command;

const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../app-cases");

const ANSWERED: &[&str] = &[
    "completion-bash-out-file",
    "completion-bash",
    "completion-fish",
    "completion-powershell",
    "completion-zsh",
    "example-021-help",
    "kept-trap-251-help",
    "kept-trap-252-thumbs",
    "example-022",
    "ls-when-false",
    "root-no-args",
    "root-unknown-command",
    "trap-015-help",
    "trap-016-h-llo-w-rld",
    "trap-207-completion",
    "trap-208-completion",
    "trap-209-completion",
    "trap-210-completion",
    "trap-211-completion",
    "trap-231-ls",
    "route-eq-completion-out",
    "route-eq-completion-short-o",
    "version",
];

/// `args = [...]` and `status.code = N` from a case's TOML (the two keys these cases use).
fn read_case(name: &str) -> (Vec<String>, i32) {
    let toml = std::fs::read_to_string(format!("{CASES}/{name}.toml")).unwrap();
    let mut args = Vec::new();
    let mut code = 0;
    for line in toml.lines() {
        if let Some(a) = line.strip_prefix("args = ") {
            args = serde_json::from_str(a).unwrap();
        }
        if let Some(c) = line.strip_prefix("status.code = ") {
            code = c.trim().parse().unwrap();
        }
    }
    (args, code)
}

fn read_or_empty(p: &str) -> Vec<u8> {
    std::fs::read(p).unwrap_or_default()
}

#[test]
fn recorded_cases_answered_by_cobra_rs() {
    if !Path::new(CASES).exists() {
        return;
    }
    let base = std::env::temp_dir().join(format!("cobra-rs-app-cases-{}", std::process::id()));
    for name in ANSWERED {
        let (args, code) = read_case(name);
        let work = base.join(name);
        std::fs::create_dir_all(&work).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_cobra-rs-probe"))
            .args(&args)
            .current_dir(&work)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{name}");
        assert_eq!(
            out.stdout,
            read_or_empty(&format!("{CASES}/{name}.stdout")),
            "{name}"
        );
        assert_eq!(
            out.stderr,
            read_or_empty(&format!("{CASES}/{name}.stderr")),
            "{name}"
        );
        if let Ok(rd) = std::fs::read_dir(format!("{CASES}/{name}.out")) {
            for e in rd.flatten() {
                let got = std::fs::read(work.join(e.file_name())).unwrap();
                assert_eq!(got, std::fs::read(e.path()).unwrap(), "{name}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}
