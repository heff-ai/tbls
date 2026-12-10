//! Differential corpus for the whole expr language (closures, every
//! builtin, time values and methods, JSON, pipes, bytes literals, function
//! values, float edge cases, regular expressions). Every case was run
//! through Go's `cmdutil.IsAllowedToExecute` (expr v1.17.8, Go 1.27) by the
//! probe in `tests/corpus2/README.md`, with `TZ=America/New_York` and `now()`
//! fixed at [`NOW`]. Cases whose Go result varies between runs (map
//! iteration order) list every observed outcome in `alts`.
//!
//! `Unsupported` is accepted only for Go answers that print memory
//! addresses or depend on Go type-descriptor addresses (see `ALLOWED`).

use serde::Deserialize;
use std::collections::BTreeMap;
use tbls_expr::{ClockReading, Options, Outcome, is_allowed_to_execute_with};

const ENV: &str = r#"{"A": "a", "N": "10", "E": "", "CI": "true", "BR": "main", "M": "Hello World", "F": "1.5", "U": "é日本", "SP": " x ", "NEG": "-3", "env": "should not replace $env", "MY-VAR": "dash", "1": "one", "A$B": "dollar", "É": "e-acute", "TEST_ENV1": "a", "TEST_ENV2": "$TEST_ENV1", "TAB": "a\tb", "NL": "l1\nl2", "BIG": "99999999999999999999", "HEX": "0x10", "PLUS": "+7", "INF": "inf", "NAN": "NaN", "Z": "0", "T": "true", "FALSE": "false", "CSV": "a,b,,c", "RE": "^a+$", "BADRE": "(", "Q": "it's"}"#;

/// 2026-03-08T06:59:59.123456789Z, without a monotonic reading.
const NOW: (i64, i32) = (1_772_953_199, 123_456_789);

/// Unsupported reasons that are Go's own non-reproducibility.
const ALLOWED: &[&str] = &[
    "fmt prints a func value as its address",
    "fmt prints Location.cacheZone as a pointer address",
    "fmt orders map keys of different types by Go type addresses",
    "fmt prints a pointer inside a container as an address",
];

fn fixed_clock() -> ClockReading {
    ClockReading {
        sec: NOW.0,
        nsec: NOW.1,
        mono: None,
    }
}

#[derive(Deserialize)]
struct Case {
    when: String,
    ok: Option<bool>,
    err: Option<String>,
    alts: Option<Vec<String>>,
    #[serde(default)]
    go_compile_panic: bool,
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn code(o: &Outcome) -> Option<String> {
    match o {
        Outcome::Bool(true) => Some("T".into()),
        Outcome::Bool(false) => Some("F".into()),
        Outcome::Error(e) => Some(format!("E{e}")),
        Outcome::Unsupported(_) => None,
    }
}

fn run_file(name: &str) -> TestResult {
    let env: BTreeMap<String, String> = serde_json::from_str(ENV)?;
    let opts = Options {
        clock: Some(fixed_clock),
        tz: Some(Some("America/New_York".into())),
    };
    let path = format!("{}/tests/corpus2/{name}.jsonl", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path)?;
    let mut total = 0usize;
    let mut mismatches = Vec::new();
    let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let case: Case = serde_json::from_str(line)?;
        total += 1;
        let got = is_allowed_to_execute_with(&case.when, &env, &opts);
        if let Outcome::Unsupported(why) = &got {
            *unsupported.entry(why.clone()).or_default() += 1;
            if !ALLOWED.contains(&why.as_str()) && !case.go_compile_panic {
                mismatches.push(format!("{:?}: unsupported {why}", case.when));
            }
            continue;
        }
        if case.go_compile_panic {
            mismatches.push(format!("{:?}: Go panics, Rust answered {got:?}", case.when));
            continue;
        }
        let got = code(&got).unwrap_or_default();
        let ok = match &case.alts {
            Some(alts) => alts.contains(&got),
            None => {
                let want = match (case.ok, &case.err) {
                    (Some(true), _) => "T".to_string(),
                    (Some(false), _) => "F".to_string(),
                    (None, Some(e)) => format!("E{e}"),
                    (None, None) => String::new(),
                };
                want == got
            }
        };
        if !ok {
            mismatches.push(format!(
                "{:?}\n  go:   {:?} {:?} {:?}\n  rust: {got:?}",
                case.when, case.ok, case.err, case.alts
            ));
        }
    }
    let unsup_total: usize = unsupported.values().sum();
    eprintln!("{name}: {total} cases, {unsup_total} unsupported");
    for (why, n) in &unsupported {
        eprintln!("  unsupported {n:5} {why}");
    }
    for m in mismatches.iter().take(20) {
        eprintln!("MISMATCH {m}");
    }
    assert!(total > 0, "empty corpus {name}");
    assert!(
        mismatches.is_empty(),
        "{name}: {} mismatches",
        mismatches.len()
    );
    Ok(())
}

#[test]
fn predicates() -> TestResult {
    run_file("predicates")
}

#[test]
fn pipes() -> TestResult {
    run_file("pipes")
}

#[cfg(target_arch = "x86_64")]
#[test]
fn builtins() -> TestResult {
    run_file("builtins")
}

#[test]
fn time() -> TestResult {
    run_file("time")
}

#[test]
fn misc() -> TestResult {
    run_file("misc")
}

#[test]
fn regex() -> TestResult {
    run_file("regex")
}

// Recorded on amd64: `**` with a fractional exponent uses Go's amd64
// assembly Exp/Log, and out-of-range float-to-int conversions follow the
// CPU instruction Go emits (see `value::go_f64_to_int`).
#[cfg(target_arch = "x86_64")]
#[test]
fn numbers() -> TestResult {
    run_file("numbers")
}

#[test]
fn bytes() -> TestResult {
    run_file("bytes")
}

#[test]
fn funcvalues() -> TestResult {
    run_file("funcvalues")
}
