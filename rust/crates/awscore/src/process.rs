//! `credentials/processcreds` (v1.21.0): the `credential_process` of the shared config
//! (ADR-020; the program the user configured, run exactly as the SDK runs it).
//!
//! `DefaultNewCommandBuilder`: `exec.CommandContext(ctx, "sh", "-c", <command>)`
//! (`cmd.exe /C <command>` on windows): the documented behaviour is that the command line is
//! interpreted by the shell. `cmd.Env = os.Environ()` (with the `aws_*` DSN parameters tbls
//! `os.Setenv`s), `Stdin = os.Stdin` and `Stderr = os.Stderr` (for MFA prompts), stdout
//! captured. The context has the default one-minute timeout; at the deadline the shell is
//! killed (`signal: killed`). The output is `json.Unmarshal`ed into
//! `CredentialProcessResponse` and checked (`Version` 1, `AccessKeyId`, `SecretAccessKey`).
//! Every error is `process provider error: ...`. The credentials are only held in memory;
//! nothing is logged or written.

use gcpauth::gojson::{self, FieldDef, StructDef, Ty};

use crate::awscfg::Credentials;
use crate::client::{OpError, OpResult};
use crate::env::Env;
use crate::goerr::GoError;

/// `processcreds.DefaultTimeout`.
pub const DEFAULT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn provider_error(m: impl std::fmt::Display) -> OpError {
    OpError::Go(GoError::text(format!("process provider error: {m}")))
}

/// `Provider.Retrieve`.
pub fn retrieve(command: &str, env: &Env) -> OpResult<Credentials> {
    let out = execute(command, env, DEFAULT_TIMEOUT)?;
    parse_output(&out)
}

/// `executeCredentialProcess`: the stdout of a successful run.
pub fn execute(command: &str, env: &Env, timeout: std::time::Duration) -> OpResult<Vec<u8>> {
    if command.is_empty() {
        // NewProvider("") leaves Args empty; credential_process = "" never gets here.
        return Err(provider_error(
            "failed to prepare command: command must not be empty",
        ));
    }
    let (shell, flag) = if cfg!(windows) {
        ("cmd.exe", "/C")
    } else {
        ("sh", "-c")
    };
    let argv = vec![
        shell.as_bytes().to_vec(),
        flag.as_bytes().to_vec(),
        command.as_bytes().to_vec(),
    ];
    let start_err = |t: String| provider_error(format!("error in credential_process: {t}"));
    let path = match goexec::command_path(shell, &env.get("PATH")) {
        Ok(p) => p,
        Err(goexec::Error::Go(t)) => return Err(start_err(t)),
        Err(goexec::Error::Unsupported(u)) => return Err(start_err(u)),
    };
    let environ = env.environ();
    let spec = goexec::Spec {
        path: path.as_bytes(),
        argv: &argv,
        env: &environ,
        stdin: goexec::Stdin::Inherit,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Inherit,
        timeout: Some(timeout),
    };
    let f = match goexec::run_spec(&spec) {
        Ok(f) => f,
        Err(goexec::StartError::Go(t)) => return Err(start_err(t)),
        Err(goexec::StartError::Errno(n)) => {
            // syscall.Errno.Error: the table text, else "errno N".
            let t = gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"));
            return Err(start_err(format!("fork/exec {path}: {t}")));
        }
        Err(goexec::StartError::Unsupported(u)) => return Err(start_err(u)),
    };
    if let Some(e) = f.wait_error() {
        if f.deadline_passed {
            return Err(provider_error(format!("credential process timed out: {e}")));
        }
        return Err(start_err(e));
    }
    let mut out = f.stdout;
    if cfg!(windows) {
        // "windows adds slashes to quotes"
        out = replace_all(&out, b"\\\"", b"\"");
    }
    Ok(out)
}

/// What replaces a secret value in an echoed process output (Go's `url.URL.Redacted` mask,
/// as `godiag` uses it).
pub const MASK: &[u8] = b"xxxxx";

/// The member names whose string values are secrets, folded as `encoding/json` matches
/// field names (case-insensitively, `U+017F` as `s`, `U+212A` as `k`).
fn is_secret_member(raw_key: &[u8]) -> bool {
    let key = json_unescape_lossy(raw_key);
    let folded: String = key
        .chars()
        .map(|c| match c {
            '\u{17f}' => 's',
            '\u{212a}' => 'k',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    matches!(folded.as_str(), "secretaccesskey" | "sessiontoken")
}

/// The text of a JSON string's contents (escapes decoded; invalid escapes kept as written).
fn json_unescape_lossy(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('u') => {
                let hex: String = (0..4).filter_map(|_| it.next()).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                }
            }
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some(o) => out.push(o),
            None => out.push('\\'),
        }
    }
    out
}

/// The end of the JSON string starting at `start` (the index of its opening quote): the index
/// after the closing quote and `true`, or `b.len()` and `false` when it is not terminated.
fn string_end(b: &[u8], start: usize) -> (usize, bool) {
    let mut i = start + 1;
    while let Some(&c) = b.get(i) {
        match c {
            b'\\' => i += 2,
            b'"' => return (i + 1, true),
            _ => i += 1,
        }
    }
    (b.len(), false)
}

/// `out` with the string value of every `"SecretAccessKey"` / `"SessionToken"` member
/// replaced by [`MASK`] (lexically, so that malformed or cut-off output is masked too; an
/// unterminated secret value is masked to the end).
pub fn mask_secret_members(out: &[u8]) -> Vec<u8> {
    let ws = |c: u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n');
    let mut res = Vec::with_capacity(out.len());
    let mut i = 0;
    while i < out.len() {
        let c = out.get(i).copied().unwrap_or_default();
        if c != b'"' {
            res.push(c);
            i += 1;
            continue;
        }
        let (key_end, key_closed) = string_end(out, i);
        res.extend_from_slice(out.get(i..key_end).unwrap_or_default());
        let mut k = key_end;
        while out.get(k).copied().is_some_and(ws) {
            k += 1;
        }
        if !key_closed
            || out.get(k) != Some(&b':')
            || !is_secret_member(out.get(i + 1..key_end - 1).unwrap_or_default())
        {
            i = key_end;
            continue;
        }
        let mut v = k + 1;
        while out.get(v).copied().is_some_and(ws) {
            v += 1;
        }
        if out.get(v) != Some(&b'"') {
            i = key_end;
            continue;
        }
        let (v_end, v_closed) = string_end(out, v);
        res.extend_from_slice(out.get(key_end..=v).unwrap_or_default());
        res.extend_from_slice(MASK);
        if v_closed {
            res.push(b'"');
        }
        i = v_end;
    }
    res
}

fn replace_all(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b.get(i..).is_some_and(|r| r.starts_with(from)) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.extend(b.get(i).copied());
            i += 1;
        }
    }
    out
}

const fn f(name: &'static str, ty: Ty) -> FieldDef {
    FieldDef {
        name,
        ty,
        embedded_in: None,
    }
}

static RESPONSE: StructDef = StructDef {
    name: "CredentialProcessResponse",
    type_string: "processcreds.CredentialProcessResponse",
    fields: &[
        f("Version", Ty::Int("int")),
        f("AccessKeyId", Ty::Str),
        f("SecretAccessKey", Ty::Str),
        f("SessionToken", Ty::Str),
        f("Expiration", Ty::Time),
        f("AccountId", Ty::Str),
    ],
};

/// The JSON checks of `Provider.Retrieve`.
pub fn parse_output(out: &[u8]) -> OpResult<Credentials> {
    let parse_failed = |e: String| {
        // fmt %s of the raw output: the bytes as they are, except that the values of the
        // secret members (`SecretAccessKey`, `SessionToken`) are masked: Go prints them, the
        // port never prints a secret (RULES, ADR-020 "Deviations"). The message is text:
        // bytes that are not UTF-8 print as U+FFFD.
        let masked = mask_secret_members(out);
        Err(provider_error(format!(
            "parse failed of process output: {}, error: {e}",
            String::from_utf8_lossy(&masked)
        )))
    };
    if let Err(t) = gojson::check_valid(out) {
        return parse_failed(t);
    }
    // encoding/json (json/v2 underneath): the first failing member in document order is the
    // error reported, a type error or the time.Parse error of `Expiration` (`Ty::Time`).
    let rec = match gojson::unmarshal_struct(out, &RESPONSE) {
        Ok(r) => r,
        Err(gojson::DecodeError::Go(t)) | Err(gojson::DecodeError::Unsupported(t)) => {
            return parse_failed(t);
        }
    };
    let expires = crate::endpointcreds::decoded_time(&rec.str("Expiration"));
    if rec.int("Version") != 1 {
        return Err(provider_error("wrong version in process output (not 1)"));
    }
    if rec.str("AccessKeyId").is_empty() {
        return Err(provider_error("missing AccessKeyId in process output"));
    }
    if rec.str("SecretAccessKey").is_empty() {
        return Err(provider_error("missing SecretAccessKey in process output"));
    }
    Ok(Credentials {
        access_key_id: rec.str("AccessKeyId"),
        secret_access_key: rec.str("SecretAccessKey"),
        session_token: rec.str("SessionToken"),
        account_id: rec.str("AccountId"),
        expires,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn err(out: &str) -> String {
        match parse_output(out.as_bytes()) {
            Err(OpError::Go(g)) => g.to_string(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn output_checks() {
        let c = parse_output(
            br#"{"Version":1,"AccessKeyId":"AK","SecretAccessKey":"SK","SessionToken":"ST","AccountId":"1","Expiration":"2030-01-02T03:04:05Z"}"#,
        )
        .unwrap();
        assert_eq!(c.access_key_id, "AK");
        assert_eq!(c.session_token, "ST");
        assert!(c.expires.is_some());
        // encoding/json matches field names case-insensitively.
        let c = parse_output(br#"{"version":1,"accesskeyid":"A","SECRETACCESSKEY":"S"}"#).unwrap();
        assert_eq!((c.access_key_id.as_str(), c.expires), ("A", None));
        assert_eq!(
            err(r#"{"Version":2}"#),
            "process provider error: wrong version in process output (not 1)"
        );
        assert_eq!(
            err(r#"{"Version":1,"SecretAccessKey":"S"}"#),
            "process provider error: missing AccessKeyId in process output"
        );
        assert_eq!(
            err(r#"{"Version":1,"AccessKeyId":"A"}"#),
            "process provider error: missing SecretAccessKey in process output"
        );
        assert_eq!(
            err(""),
            "process provider error: parse failed of process output: , error: unexpected end of JSON input"
        );
    }

    #[test]
    fn secrets_never_echoed() {
        let m = |s: &str| String::from_utf8(mask_secret_members(s.as_bytes())).unwrap();
        assert_eq!(
            m(
                r#"{"AccessKeyId":"AK","SecretAccessKey":"S1","SessionToken" : "T\"1","Expiration":"x"}"#
            ),
            r#"{"AccessKeyId":"AK","SecretAccessKey":"xxxxx","SessionToken" : "xxxxx","Expiration":"x"}"#
        );
        assert_eq!(
            m(r#"{"secretaccesskey":"S","SESSIONTOKEN":"T","sessiontoken":5}"#),
            r#"{"secretaccesskey":"xxxxx","SESSIONTOKEN":"xxxxx","sessiontoken":5}"#
        );
        assert_eq!(
            m("{\"\u{17f}ecretAccessKey\":\"S\"}"),
            "{\"\u{17f}ecretAccessKey\":\"xxxxx\"}"
        );
        // Cut off inside the secret: masked to the end.
        assert_eq!(
            m(r#"{"SecretAccessKey":"abc\"#),
            r#"{"SecretAccessKey":"xxxxx"#
        );
        assert_eq!(m(r#"{"SecretAccessKey""#), r#"{"SecretAccessKey""#);
        assert_eq!(m("plain text"), "plain text");
        let e = err(
            r#"{"Version":1,"AccessKeyId":"A","SecretAccessKey":"TOPSECRET","SessionToken":"STOK","Expiration":"tomorrow"}"#,
        );
        assert!(!e.contains("TOPSECRET") && !e.contains("STOK"), "{e}");
        assert!(e.contains(r#""SecretAccessKey":"xxxxx""#), "{e}");
        let e = err(r#"{"Version":1,"SecretAccessKey":"TOPSECRET",}"#);
        assert!(!e.contains("TOPSECRET"), "{e}");
    }

    #[test]
    fn replace_quotes() {
        assert_eq!(replace_all(br#"{\"a\":1}"#, b"\\\"", b"\""), br#"{"a":1}"#);
    }
}
