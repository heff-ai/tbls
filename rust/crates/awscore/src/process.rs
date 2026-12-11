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

use gcpauth::gojson::{self, FieldDef, Kind as JKind, StructDef, Ty};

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
    let unsupported = |u: String| OpError::Unsupported(u);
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
        Err(goexec::Error::Unsupported(u)) => return Err(unsupported(u)),
    };
    let environ = env.environ();
    let spec = goexec::Spec {
        path: path.as_bytes(),
        argv: &argv,
        env: &environ,
        stdin: goexec::Stdin::Inherit,
        stderr: goexec::Stderr::Inherit,
        timeout: Some(timeout),
    };
    let f = match goexec::run_spec(&spec) {
        Ok(f) => f,
        Err(goexec::StartError::Go(t)) => return Err(start_err(t)),
        Err(goexec::StartError::Errno(n)) => {
            let t = gosys::errno::errno_text(i64::from(n))
                .ok_or_else(|| unsupported(format!("errno {n} text")))?;
            return Err(start_err(format!("fork/exec {path}: {t}")));
        }
        Err(goexec::StartError::Unsupported(u)) => return Err(unsupported(u)),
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
        f("Expiration", Ty::Raw),
        f("AccountId", Ty::Str),
    ],
};

/// The JSON checks of `Provider.Retrieve`.
pub fn parse_output(out: &[u8]) -> OpResult<Credentials> {
    let unsupported = |u: String| Err(OpError::Unsupported(u));
    let parse_failed = |e: String| {
        // fmt %s of the raw output: the bytes as they are.
        match std::str::from_utf8(out) {
            Ok(o) => Err(provider_error(format!(
                "parse failed of process output: {o}, error: {e}"
            ))),
            Err(_) => unsupported("credential_process output that is not UTF-8 in an error".into()),
        }
    };
    if let Err(t) = gojson::check_valid(out) {
        if t == gojson::UNSUPPORTED_SYNTAX {
            return unsupported("a JSON syntax error text that is not reproduced".into());
        }
        return parse_failed(t);
    }
    let rec = match gojson::unmarshal_struct(out, &RESPONSE) {
        Ok(r) => r,
        Err(gojson::DecodeError::Go(t)) => return parse_failed(t),
        Err(gojson::DecodeError::Unsupported(u)) => return unsupported(u),
    };
    let expires = match rec.raw("Expiration") {
        None => None,
        Some(raw) => match gojson::parse_valid(&raw).kind {
            JKind::Null => None,
            JKind::String(s) => match crate::endpointcreds::parse_rfc3339(&s) {
                Some(n) => Some(n),
                None => {
                    return unsupported(format!(
                        "a credential_process Expiration Go's time.Time may reject ({s})"
                    ));
                }
            },
            _ => {
                return unsupported(
                    "a non-string credential_process Expiration (time.Time.UnmarshalJSON)".into(),
                );
            }
        },
    };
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
    fn replace_quotes() {
        assert_eq!(replace_all(br#"{\"a\":1}"#, b"\\\"", b"\""), br#"{"a":1}"#);
    }
}
