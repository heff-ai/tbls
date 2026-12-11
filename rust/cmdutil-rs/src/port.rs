//! The Rust port of `cmdutil/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Port of `PickOption` (`cmdutil/option.go:8`).
pub fn pick_option(args: Vec<String>, opts: Vec<String>) -> Result<serde_json::Value, String> {
    let (v, remains) = pick(&args, &opts);
    Ok(serde_json::json!([v, remains]))
}

/// `PickOption` with plain types: the value of the last matching option, and the other
/// arguments. A matched `opt=value` does not clear a pending skip, as in the original.
pub fn pick(args: &[String], opts: &[String]) -> (String, Vec<String>) {
    let mut v = String::new();
    let mut skip_next = false;
    let mut remains = Vec::new();
    'args: for (i, a) in args.iter().enumerate() {
        for opt in opts {
            // A trailing option has no value: it stays in remains for the caller to report.
            if a == opt && i + 1 < args.len() {
                v.clone_from(&args[i + 1]);
                skip_next = true;
                continue 'args;
            }
            if a.starts_with(&format!("{opt}=")) {
                // strings.Cut(a, "="): everything after the first '='.
                v = a
                    .split_once('=')
                    .map(|(_, rest)| rest.to_string())
                    .unwrap_or_default();
                continue 'args;
            }
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        remains.push(a.clone());
    }
    (v, remains)
}

/// Port of `IsAllowedToExecute` (`cmdutil/when.go:37`).
pub fn is_allowed_to_execute(when: String) -> Result<bool, String> {
    match when_outcome(&when) {
        Outcome::Bool(allowed) => Ok(allowed),
        Outcome::Error(message) => Err(message),
        // The glue falls back to the original before reaching here; through the bindings an
        // unported construct is an error rather than a guess.
        Outcome::Unsupported(reason) => Err(format!("Unsupported: {reason}")),
    }
}

pub use tbls_expr::Outcome;

/// `IsAllowedToExecute` with the outcome the front door needs (an error's bytes as lossy
/// text; see [`when_outcome_bytes`]).
pub fn when_outcome(when: &str) -> Outcome {
    match when_outcome_bytes(when.as_bytes()) {
        tbls_expr::BytesOutcome::Bool(b) => Outcome::Bool(b),
        tbls_expr::BytesOutcome::Error(e) => {
            Outcome::Error(String::from_utf8_lossy(&e).into_owned())
        }
        tbls_expr::BytesOutcome::Crash(r) => Outcome::Unsupported(r),
    }
}

/// `IsAllowedToExecute(when)` on Go's bytes: the expression (an argument that may not be
/// UTF-8) and `envMap()` of the process environment as Go holds it. `Error` is the bytes of
/// `err.Error()`; `Crash` is a Go panic recorded with `godiag::crash`.
pub fn when_outcome_bytes(when: &[u8]) -> tbls_expr::BytesOutcome {
    tbls_expr::is_allowed_to_execute_bytes(when, &env_map(), &tbls_expr::Options::default())
}

/// `envMap`: `strings.Cut(kv, "=")` of every entry of `os.Environ()` (the startup
/// environment with later duplicates of a name dropped, entries without `=` skipped).
fn env_map() -> BTreeMap<Vec<u8>, Vec<u8>> {
    goexec::go_environ(&goexec::startup_environ(), &[])
        .into_iter()
        .filter_map(|kv| {
            let i = kv.iter().position(|&c| c == b'=')?;
            Some((kv.get(..i)?.to_vec(), kv.get(i + 1..)?.to_vec()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn pick_option_go_table() {
        assert_eq!(
            pick(&args(&["-a", "-b", "B", "-c"]), &args(&["-b"])),
            ("B".into(), args(&["-a", "-c"]))
        );
        assert_eq!(
            pick(&args(&["-b"]), &args(&["-b"])),
            (String::new(), args(&["-b"]))
        );
        assert_eq!(
            pick(&args(&["-b=B=BB"]), &args(&["-b"])),
            ("B=BB".into(), args(&[]))
        );
        // A matched `opt=value` keeps a pending skip, so the next word is dropped.
        assert_eq!(
            pick(
                &args(&["-c", "--config=a", "b"]),
                &args(&["-c", "--config"])
            ),
            ("a".into(), args(&[]))
        );
    }

    #[test]
    fn when_basics() {
        assert_eq!(is_allowed_to_execute(String::new()), Ok(true));
        assert_eq!(is_allowed_to_execute("false".into()), Ok(false));
        assert_eq!(
            is_allowed_to_execute("$TBLS_NO_SUCH_VAR_X == ''".into()),
            Ok(true)
        );
        assert_eq!(
            is_allowed_to_execute("123".into()),
            Err("expected bool, but got int".into())
        );
    }
}
