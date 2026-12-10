//! The errno, signal and errno-constant tables against the golden files `probes/gen.sh`
//! writes from Go 1.27.3 (linux/amd64 checked against the real syscall package there).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gosys::errno::errno_text_for;
use gosys::signal::signal_text_for;
use gosys::{Goarch, Goos};

fn golden(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/golden/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("golden file")
}

#[test]
fn unix_errno_and_signal_tables() {
    let mut n = 0;
    for (goos, goarch, file) in [
        (Goos::Linux, Goarch::Amd64, "linux_amd64.txt"),
        (Goos::Linux, Goarch::Arm64, "linux_arm64.txt"),
        (Goos::Darwin, Goarch::Amd64, "darwin_amd64.txt"),
        (Goos::Darwin, Goarch::Arm64, "darwin_arm64.txt"),
    ] {
        for line in golden(file).lines() {
            let f: Vec<&str> = line.splitn(3, '\t').collect();
            let num: i64 = f[1].parse().unwrap();
            let got = match f[0] {
                "errno" => errno_text_for(goos, goarch, num).unwrap(),
                "signal" => signal_text_for(goos, goarch, num),
                k => panic!("{k}"),
            };
            assert_eq!(got, f[2], "{file}: {line}");
            n += 1;
        }
    }
    assert!(n > 600);
}

#[test]
fn windows_tables() {
    let mut n = 0;
    for line in golden("windows.txt").lines() {
        let f: Vec<&str> = line.splitn(3, '\t').collect();
        match f[0] {
            "errno" => {
                let num: i64 = f[1].parse().unwrap();
                assert_eq!(
                    errno_text_for(Goos::Windows, Goarch::Amd64, num).as_deref(),
                    Some(f[2]),
                    "{line}"
                );
            }
            "signal" => {
                let num: i64 = f[1].parse().unwrap();
                assert_eq!(signal_text_for(Goos::Windows, Goarch::Amd64, num), f[2]);
            }
            "name" => {
                let v: i64 = f[2].parse().unwrap();
                assert_eq!(windows_const(f[1]), Some(v), "{line}");
            }
            k => panic!("{k}"),
        }
        n += 1;
    }
    assert!(n > 250);
}

fn windows_const(name: &str) -> Option<i64> {
    use gosys::tables::windows::*;
    Some(match name {
        "ENOENT" => ENOENT,
        "ENOTDIR" => ENOTDIR,
        "EACCES" => EACCES,
        "EINVAL" => EINVAL,
        "ECONNREFUSED" => ECONNREFUSED,
        "EWINDOWS" => EWINDOWS,
        _ => return Some(name_value(name)),
    })
}

// Every other name: checked through the generated module's own list.
fn name_value(name: &str) -> i64 {
    gosys::tables::WINDOWS_NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
        .unwrap_or(-1)
}

#[test]
fn unix_errno_constants() {
    for (file, names) in [
        ("linux_names.txt", gosys::tables::LINUX_NAMES),
        ("darwin_names.txt", gosys::tables::DARWIN_NAMES),
    ] {
        for line in golden(file).lines() {
            let f: Vec<&str> = line.splitn(3, '\t').collect();
            let v: i64 = f[2].parse().unwrap();
            let got = names.iter().find(|(n, _)| *n == f[1]).map(|(_, v)| *v);
            assert_eq!(got, Some(v), "{file}: {line}");
        }
    }
    assert_eq!(gosys::tables::linux::ECONNREFUSED, 111);
    assert_eq!(gosys::tables::darwin::ECONNREFUSED, 61);
}
