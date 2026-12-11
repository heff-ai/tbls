//! Differential corpus: every `--when` expression in `corpus.jsonl` was run
//! through the real Go `cmdutil.IsAllowedToExecute` (expr v1.17.8) with the
//! environment below; the Rust port must return the same boolean or the
//! byte-identical error string. `Unsupported` (a Go crash) never happens for these
//! cases. Go's compiler panics (`go_compile_panic`, recovered by `expr.Compile` into an
//! error that appends the goroutine stack) are an error with Go's first line and the fixed
//! stack placeholder.

use serde::Deserialize;
use std::collections::BTreeMap;
use tbls_expr::{Outcome, is_allowed_to_execute};

const ENV: &str = r#"{"A": "a", "N": "10", "E": "", "CI": "true", "BR": "main", "M": "Hello World", "F": "1.5", "U": "é日本", "SP": " x ", "NEG": "-3", "env": "should not replace $env", "MY-VAR": "dash", "1": "one", "A$B": "dollar", "É": "e-acute", "TEST_ENV1": "a", "TEST_ENV2": "$TEST_ENV1", "TAB": "a\tb", "NL": "l1\nl2", "BIG": "99999999999999999999", "HEX": "0x10", "PLUS": "+7", "INF": "inf", "NAN": "NaN", "Z": "0", "T": "true", "FALSE": "false", "CSV": "a,b,,c", "RE": "^a+$", "BADRE": "(", "Q": "it's"}"#;

/// Upper bound on tolerated `Unsupported` results (regression guard).
const MAX_UNSUPPORTED: usize = 0;

#[derive(Deserialize)]
struct Case {
    tag: String,
    when: String,
    ok: Option<bool>,
    err: Option<String>,
    #[serde(default)]
    go_compile_panic: bool,
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn env() -> Result<BTreeMap<String, String>, serde_json::Error> {
    serde_json::from_str(ENV)
}

#[test]
fn corpus_matches_go() -> TestResult {
    let env = env()?;
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus.jsonl"))?;
    let mut total = 0usize;
    let mut gate = 0usize;
    let mut mismatches = Vec::new();
    let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let case: Case = serde_json::from_str(line)?;
        total += 1;
        let is_gate = case.tag == "gate";
        if is_gate {
            gate += 1;
        }
        let got = is_allowed_to_execute(&case.when, &env);
        let want = if case.go_compile_panic {
            None
        } else if let Some(b) = case.ok {
            Some(Outcome::Bool(b))
        } else {
            case.err.clone().map(Outcome::Error)
        };
        match (&got, &want) {
            (Outcome::Unsupported(why), _) => {
                *unsupported.entry(why.clone()).or_default() += 1;
                if is_gate {
                    mismatches.push((case.when.clone(), want.clone(), got.clone()));
                }
            }
            (Outcome::Error(e), None)
                if e.starts_with("error parsing regexp: ")
                    && e.ends_with(
                        "\ngoroutine 1 [running]:\n\t(goroutine stack trace not reproduced)\n",
                    ) => {}
            (_, None) => mismatches.push((case.when.clone(), want.clone(), got.clone())),
            (g, Some(w)) if g != w => {
                mismatches.push((case.when.clone(), want.clone(), got.clone()));
            }
            _ => {}
        }
    }
    let unsup_total: usize = unsupported.values().sum();
    eprintln!("corpus: {total} cases ({gate} gate), {unsup_total} unsupported");
    for (why, n) in &unsupported {
        eprintln!("  unsupported {n:5} {why}");
    }
    for (when, want, got) in mismatches.iter().take(20) {
        eprintln!("MISMATCH {when:?}\n  go:   {want:?}\n  rust: {got:?}");
    }
    assert!(gate >= 211, "gate cases missing from the corpus");
    assert!(mismatches.is_empty(), "{} mismatches", mismatches.len());
    assert!(
        unsup_total <= MAX_UNSUPPORTED,
        "too many unsupported: {unsup_total}"
    );
    Ok(())
}

#[test]
fn empty_is_true() -> TestResult {
    let env = env()?;
    assert_eq!(is_allowed_to_execute("", &env), Outcome::Bool(true));
    Ok(())
}

#[test]
fn examples() -> TestResult {
    let env = env()?;
    let cases: &[(&str, Outcome)] = &[
        ("$A == 'a'", Outcome::Bool(true)),
        ("$MISSING == ''", Outcome::Bool(true)),
        ("'A' in Env && !('A' in $env)", Outcome::Bool(true)),
        ("$CI", Outcome::Error("expected bool, but got string".into())),
        (
            "$CI == true",
            Outcome::Error(
                "invalid operation: == (mismatched types string and bool) (1:5)\n | $CI == true\n | ....^"
                    .into(),
            ),
        ),
        (
            "($A == 'a'",
            Outcome::Error("unexpected token EOF (1:10)\n | ($A == 'a'\n | .........^".into()),
        ),
    ];
    for (when, want) in cases {
        assert_eq!(&is_allowed_to_execute(when, &env), want, "{when}");
    }
    Ok(())
}

/// Deeply nested and very long inputs (Go has no depth limit; it caps the
/// tree at 10000 nodes). Expected values were captured from the Go probe.
#[test]
fn deep_inputs() -> TestResult {
    let env = env()?;
    let n = 5000;
    let cases: Vec<(String, Outcome)> = vec![
        (
            format!("{}true{}", "(".repeat(n), ")".repeat(n)),
            Outcome::Bool(true),
        ),
        (format!("{}true", "!".repeat(n)), Outcome::Bool(true)),
        (format!("{}true", "!".repeat(n - 1)), Outcome::Bool(false)),
        (format!("{}1 == 1", "-".repeat(n)), Outcome::Bool(true)),
        (vec!["true"; n].join(" && "), Outcome::Bool(true)),
        (
            format!("{} ?? true", vec!["nil"; 4000].join(" ?? ")),
            Outcome::Bool(true),
        ),
        (
            format!("{}'a'{} == 'A'", "upper(".repeat(n), ")".repeat(n)),
            Outcome::Bool(true),
        ),
        (
            (0..3000)
                .map(|i| format!("let x{i} = {i}; "))
                .collect::<String>()
                + "true",
            Outcome::Bool(true),
        ),
    ];
    for (when, want) in &cases {
        assert_eq!(&is_allowed_to_execute(when, &env), want, "{}", &when[..40]);
    }
    let too_many = vec!["true"; 5001].join(" && ");
    let got = is_allowed_to_execute(&too_many, &env);
    let Outcome::Error(msg) = got else {
        return Err(format!("expected node-limit error, got {got:?}").into());
    };
    assert!(msg.starts_with(
        "compilation failed: expression exceeds maximum allowed nodes (1:40004)\n | true && "
    ));
    Ok(())
}
