//! The Rust port of `cmdutil/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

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
                v = a.split_once('=').map(|(_, rest)| rest.to_string()).unwrap_or_default();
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
    let _ = &when;
    unimplemented!("port `IsAllowedToExecute` from cmdutil/when.go")
}
