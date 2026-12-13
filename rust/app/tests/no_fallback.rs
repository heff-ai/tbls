//! Lift check: the standalone binary has no route back to the Go original.
//!
//! Fails when the front door's fallback (`src/original.rs`), a kill switch
//! (`RUST_ANYTHING_MODE`, `RUST_ANYTHING_UNIT_<NAME>`, `TBLS_RUST_NO_FALLBACK`) or a decline
//! constructor (`Fail::Decline`, `Outcome::Decline`, `decline(..)`) comes back into the source
//! of the app or of any crate under `rust/` (only `src/` directories: tests and probes may
//! name the old vocabulary), or when one of the variants renamed to `Internal` at the lift
//! (never produced, not crash carriers) is reintroduced as `Unsupported`.
//!
//! Crash carriers stay (`schema_rs::Error::Unsupported`, `datasource_rs::Error::Unsupported`
//! and the crates that record Go panics with `godiag::crash`, D7/ADR-024): the front door
//! prints the recorded crash, or an internal error when there is none; it never executes Go.

use std::fs;
use std::path::{Path, PathBuf};

/// Text that must not appear in any `src/**/*.rs` under `rust/` (outside `vendor/`).
const FORBIDDEN: &[&str] = &[
    "mod original",
    "original::run",
    "original::report_fallbacks",
    "RUST_ANYTHING_MODE",
    "RUST_ANYTHING_UNIT_",
    "RUST_ANYTHING_FALLBACK",
    "TBLS_RUST_NO_FALLBACK",
    "Fail::Decline",
    "Outcome::Decline",
    "Decline(String)",
    "fn decline",
    "decline(",
];

/// Crates whose `Unsupported` variant was renamed to `Internal` at the lift: none of them
/// records Go crashes, and the variant was never produced on a supported target.
const RENAMED: &[&str] = &[
    "crates/gonet",
    "crates/gohttp",
    "crates/azidentity",
    "crates/gosys",
    "crates/goexec",
];

fn rust_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if p.is_dir() {
            if matches!(
                name.as_ref(),
                "target" | "vendor" | ".git" | "app-cases" | "research" | "node_modules"
            ) {
                continue;
            }
            walk(&p, out);
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

/// Every `.rs` file inside a `src/` directory under `rust/`.
fn sources() -> Vec<PathBuf> {
    let mut all = Vec::new();
    walk(&rust_root(), &mut all);
    all.retain(|p| p.components().any(|c| c.as_os_str() == "src"));
    all
}

/// The line without a trailing `//` comment (doc comments may describe the history).
fn code(line: &str) -> &str {
    let t = line.trim_start();
    if t.starts_with("//") {
        return "";
    }
    line
}

#[test]
fn the_go_fallback_is_gone() {
    let app = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(
        !app.join("src/original.rs").exists(),
        "src/original.rs is back: the lifted app must not run the Go original"
    );
    let manifest = fs::read_to_string(app.join("Cargo.toml")).unwrap_or_default();
    assert!(
        !manifest.contains("RUST_ANYTHING_REPO"),
        "Cargo.toml points at the original's repository"
    );
}

#[test]
fn no_decline_constructor_or_kill_switch_remains() {
    let files = sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    let root = rust_root();
    let mut hits = Vec::new();
    for f in &files {
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        let rel = f.strip_prefix(&root).unwrap_or(f).display().to_string();
        let renamed = RENAMED.iter().any(|c| rel.starts_with(&format!("{c}/")));
        for (n, line) in text.lines().enumerate() {
            let c = code(line);
            for pat in FORBIDDEN {
                if c.contains(pat) {
                    hits.push(format!("{rel}:{}: {pat}", n + 1));
                }
            }
            if renamed
                && (c.contains("Unsupported(")
                    && !c.contains("tlskit::Error::Unsupported")
                    && !c.contains("XErr::Unsupported"))
            {
                hits.push(format!("{rel}:{}: Unsupported( (renamed to Internal)", n + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "decline vocabulary after the lift:\n{}",
        hits.join("\n")
    );
}
