//! `cloud.google.com/go/auth`'s executable subject token provider (an `external_account`
//! whose `credential_source.executable.command` the user configured; ADR-020): the output
//! file cache, `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1`, `strings.Fields(command)` run
//! with `exec.CommandContext` (the process environment plus the `GOOGLE_EXTERNAL_ACCOUNT_*`
//! variables, stdout and stderr captured, the configured timeout), and the response checks
//! with Go's texts. Runs through `crates/goexec` (Go's child setup and error texts).

use crate::Ctx;
use crate::gojson::{Kind, Node};

/// The `credential_source.executable` of an external account, with the account fields the
/// command's environment carries.
#[derive(Clone, Debug)]
pub struct ExecSource {
    pub command: String,
    pub timeout_millis: i64,
    pub output_file: String,
    pub audience: String,
    pub subject_token_type: String,
    pub impersonation_url: String,
}

/// An error, and whether it is a `nonCacheableError` (output-file reads ignore those).
struct ExecErr {
    text: String,
    non_cacheable: bool,
}

fn err(t: String) -> ExecErr {
    ExecErr {
        text: t,
        non_cacheable: false,
    }
}

/// The members of `executableResponse` (`json.Unmarshal`; any error is reported without its
/// text, as `jsonParsingError` does).
#[derive(Default)]
struct Resp {
    version: i64,
    success: Option<bool>,
    token_type: String,
    expiration_time: i64,
    id_token: String,
    saml_response: String,
    code: String,
    message: String,
}

fn decode(data: &[u8]) -> Option<Resp> {
    let node = crate::gojson::parse(data).ok()?;
    let mut r = Resp::default();
    let members = match &node.kind {
        Kind::Object(m) => m,
        Kind::Null => return Some(r),
        _ => return None,
    };
    let int = |n: &Node| -> Option<Option<i64>> {
        match &n.kind {
            Kind::Null => Some(None),
            Kind::Number(s) => s.parse::<i64>().ok().map(Some),
            _ => None,
        }
    };
    let string = |n: &Node| -> Option<Option<String>> {
        match &n.kind {
            Kind::Null => Some(None),
            Kind::String(s) => Some(Some(s.clone())),
            _ => None,
        }
    };
    for (k, v) in members {
        match k.to_ascii_lowercase().as_str() {
            "version" => {
                if let Some(x) = int(v)? {
                    r.version = x;
                }
            }
            "success" => match &v.kind {
                Kind::Null => {}
                Kind::Bool(b) => r.success = Some(*b),
                _ => return None,
            },
            "expiration_time" => {
                if let Some(x) = int(v)? {
                    r.expiration_time = x;
                }
            }
            "token_type" => r.token_type = string(v)?.unwrap_or(r.token_type),
            "id_token" => r.id_token = string(v)?.unwrap_or(r.id_token),
            "saml_response" => r.saml_response = string(v)?.unwrap_or(r.saml_response),
            "code" => r.code = string(v)?.unwrap_or(r.code),
            "message" => r.message = string(v)?.unwrap_or(r.message),
            _ => {}
        }
    }
    Some(r)
}

/// `%q`.
fn q(s: &str) -> String {
    crate::goquote::quote_str(s)
}

impl ExecSource {
    /// `parseSubjectTokenFromSource`.
    fn parse(&self, response: &[u8], source: &str, now: i64) -> Result<String, ExecErr> {
        let missing = |f: &str| err(format!("credentials: {} missing {} field", q(source), q(f)));
        let Some(r) = decode(response) else {
            return Err(err(format!(
                "credentials: unable to parse {}: {}",
                q(source),
                String::from_utf8_lossy(response)
            )));
        };
        if r.version == 0 {
            return Err(missing("version"));
        }
        let Some(success) = r.success else {
            return Err(missing("success"));
        };
        if !success {
            if r.code.is_empty() || r.message.is_empty() {
                return Err(ExecErr {
                    text: "credentials: response must include `error` and `message` fields when unsuccessful".into(),
                    non_cacheable: true,
                });
            }
            return Err(ExecErr {
                text: format!(
                    "credentials: response contains unsuccessful response: ({}) {}",
                    r.code, r.message
                ),
                non_cacheable: true,
            });
        }
        if r.version > 1 || r.version < 0 {
            return Err(err(format!(
                "credentials: {source} contains unsupported version: {}",
                r.version
            )));
        }
        if r.expiration_time == 0 && !self.output_file.is_empty() {
            return Err(missing("expiration_time"));
        }
        if r.token_type.is_empty() {
            return Err(missing("token_type"));
        }
        if r.expiration_time != 0 && r.expiration_time < now {
            return Err(ExecErr {
                text: "credentials: the token returned by the executable is expired".into(),
                non_cacheable: true,
            });
        }
        match r.token_type.as_str() {
            "urn:ietf:params:oauth:token-type:jwt"
            | "urn:ietf:params:oauth:token-type:id_token" => {
                if r.id_token.is_empty() {
                    return Err(missing("id_token"));
                }
                Ok(r.id_token)
            }
            "urn:ietf:params:oauth:token-type:saml2" => {
                if r.saml_response.is_empty() {
                    return Err(missing("saml_response"));
                }
                Ok(r.saml_response)
            }
            _ => Err(err(format!(
                "credentials: {source} contains unsupported token type"
            ))),
        }
    }

    /// `subjectToken`: the output file, else the command.
    pub fn subject_token(&self, ctx: &Ctx) -> crate::Result<String> {
        let now = ctx.clock.now().unix();
        if !self.output_file.is_empty()
            && let Ok(data) = std::fs::read(&self.output_file)
            && !data.is_empty()
        {
            let data: Vec<u8> = data.into_iter().take(1 << 20).collect();
            match self.parse(&data, "output file", now) {
                Ok(t) if !t.is_empty() => return Ok(t),
                Ok(_) => {}
                Err(e) if e.non_cacheable => {}
                Err(e) => return Err(crate::go(e.text)),
            }
        }
        if ctx.env.get("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES") != "1" {
            return Err(crate::go(
                "credentials: executables need to be explicitly allowed (set GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES to '1') to run",
            ));
        }
        let out = self.run(ctx)?;
        self.parse(&out, "response", ctx.clock.now().unix())
            .map_err(|e| crate::go(e.text))
    }

    /// `executableEnvironment`.
    fn environment(&self, ctx: &Ctx) -> Vec<goexec::EnvEntry> {
        let mut env = goexec::go_environ(&goexec::startup_environ(), &ctx.env.setenv_overlay());
        let mut add = |s: String| env.push(s.into_bytes());
        add(format!(
            "GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE={}",
            self.audience
        ));
        add(format!(
            "GOOGLE_EXTERNAL_ACCOUNT_TOKEN_TYPE={}",
            self.subject_token_type
        ));
        add("GOOGLE_EXTERNAL_ACCOUNT_INTERACTIVE=0".into());
        if let Some(email) = impersonated_email(&self.impersonation_url) {
            add(format!(
                "GOOGLE_EXTERNAL_ACCOUNT_IMPERSONATED_EMAIL={email}"
            ));
        }
        if !self.output_file.is_empty() {
            add(format!(
                "GOOGLE_EXTERNAL_ACCOUNT_OUTPUT_FILE={}",
                self.output_file
            ));
        }
        env
    }

    /// `runtimeEnvironment.run`.
    fn run(&self, ctx: &Ctx) -> crate::Result<Vec<u8>> {
        let fields: Vec<&str> = self.command.split_whitespace().collect();
        let failed = |e: String| crate::go(format!("credentials: executable command failed: {e}"));
        let Some(name) = fields.first() else {
            return Err(failed("exec: no command".into()));
        };
        let path_env = ctx.env.get("PATH");
        let path = match goexec::command_path(name, &path_env) {
            Ok(p) => p,
            Err(goexec::Error::Go(t)) | Err(goexec::Error::Unsupported(t)) => {
                return Err(failed(t));
            }
        };
        let argv: Vec<Vec<u8>> = fields.iter().map(|s| s.as_bytes().to_vec()).collect();
        let env = self.environment(ctx);
        let timeout = std::time::Duration::from_millis(if self.timeout_millis == 0 {
            30_000
        } else {
            u64::try_from(self.timeout_millis).unwrap_or(30_000)
        });
        let spec = goexec::Spec {
            path: path.as_bytes(),
            argv: &argv,
            env: &env,
            stdin: goexec::Stdin::Null,
            stdout: goexec::Stdout::Capture,
            stderr: goexec::Stderr::Capture,
            timeout: Some(timeout),
        };
        let f = match goexec::run_spec(&spec) {
            Ok(f) => f,
            Err(goexec::StartError::Go(t)) | Err(goexec::StartError::Unsupported(t)) => {
                return Err(failed(t));
            }
            Err(goexec::StartError::Errno(n)) => {
                return Err(failed(format!(
                    "fork/exec {path}: {}",
                    gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"))
                )));
            }
        };
        if f.deadline_passed || f.killed {
            return Err(crate::go("context deadline exceeded"));
        }
        if let Some(e) = f.wait_error() {
            let code = match f.wait {
                gosys::process::Wait::Exited(c) => i64::from(c),
                gosys::process::Wait::Signaled(..) => -1,
            };
            return Err(crate::go(format!(
                "credentials: executable command failed with exit code {code}: {e}"
            )));
        }
        let trim = |b: &[u8]| -> Vec<u8> {
            let s = String::from_utf8_lossy(b);
            s.trim_matches(|c: char| c.is_whitespace())
                .as_bytes()
                .to_vec()
        };
        let stdout = trim(&f.stdout);
        if !stdout.is_empty() {
            return Ok(stdout);
        }
        Ok(trim(&f.stderr))
    }
}

/// `serviceAccountImpersonationRE`: `https://iamcredentials..+/v1/projects/-/serviceAccounts/(.*@.*):generateAccessToken`
/// (leftmost-first, greedy).
fn impersonated_email(url: &str) -> Option<String> {
    let start = url.find("https://iamcredentials")?;
    let rest = url.get(start + "https://iamcredentials".len()..)?;
    // `.` then `.+` then the fixed path: find the last match of the path (greedy `.+`).
    let marker = "/v1/projects/-/serviceAccounts/";
    let suffix = ":generateAccessToken";
    let mi = rest.get(2..).and_then(|r| r.rfind(marker)).map(|i| i + 2)?;
    let after = rest.get(mi + marker.len()..)?;
    let end = after.rfind(suffix)?;
    let email = after.get(..end)?;
    email.contains('@').then(|| email.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn src() -> ExecSource {
        ExecSource {
            command: "x".into(),
            timeout_millis: 0,
            output_file: String::new(),
            audience: "aud".into(),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt".into(),
            impersonation_url: String::new(),
        }
    }

    #[test]
    fn responses_as_go() {
        let s = src();
        let ok = br#"{"version":1,"success":true,"token_type":"urn:ietf:params:oauth:token-type:jwt","id_token":"tok"}"#;
        assert_eq!(s.parse(ok, "response", 0).ok().as_deref(), Some("tok"));
        let t = |b: &[u8]| {
            s.parse(b, "response", 0)
                .err()
                .map(|e| e.text)
                .unwrap_or_default()
        };
        assert_eq!(
            t(b"{}"),
            r#"credentials: "response" missing "version" field"#
        );
        assert_eq!(
            t(br#"{"version":1}"#),
            r#"credentials: "response" missing "success" field"#
        );
        assert_eq!(
            t(br#"{"version":1,"success":false,"code":"401","message":"no"}"#),
            "credentials: response contains unsuccessful response: (401) no"
        );
        assert_eq!(
            t(b"nope"),
            r#"credentials: unable to parse "response": nope"#
        );
        assert_eq!(
            t(br#"{"version":2,"success":true}"#),
            "credentials: response contains unsupported version: 2"
        );
    }

    #[test]
    fn impersonated_email_as_go() {
        assert_eq!(
            impersonated_email("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken").as_deref(),
            Some("sa@p.iam.gserviceaccount.com")
        );
        assert_eq!(impersonated_email("https://example.com"), None);
    }

    #[cfg(unix)]
    #[test]
    fn runs_the_command() {
        let ctx = crate::Ctx {
            http: std::sync::Arc::new(NoHttp),
            env: std::sync::Arc::new(crate::MapEnv(vec![
                ("PATH".into(), "/bin:/usr/bin".into()),
                (
                    "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES".into(),
                    "1".into(),
                ),
            ])),
            clock: std::sync::Arc::new(crate::SystemClock),
            process: crate::ProcessState::global(),
        };
        let mut s = src();
        s.command = r#"sh -c printf${IFS}'{"version":1,"success":true,"token_type":"urn:ietf:params:oauth:token-type:jwt","id_token":"'$GOOGLE_EXTERNAL_ACCOUNT_AUDIENCE'"}'"#.into();
        assert_eq!(s.subject_token(&ctx).ok().as_deref(), Some("aud"));
        s.command = "sh -c exit${IFS}3".into();
        assert_eq!(
            s.subject_token(&ctx)
                .err()
                .map(|e| e.to_string())
                .as_deref(),
            Some("credentials: executable command failed with exit code 3: exit status 3")
        );
        let ctx2 = crate::Ctx {
            env: std::sync::Arc::new(crate::MapEnv(Vec::new())),
            ..ctx
        };
        assert_eq!(
            s.subject_token(&ctx2)
                .err()
                .map(|e| e.to_string())
                .as_deref(),
            Some(
                "credentials: executables need to be explicitly allowed (set GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES to '1') to run"
            )
        );
    }

    struct NoHttp;
    impl crate::Transport for NoHttp {
        fn round_trip(
            &self,
            _: &crate::Request,
        ) -> std::result::Result<crate::Response, crate::HttpError> {
            Err(crate::HttpError::NewRequest("no network".into()))
        }
        fn lookup_host(
            &self,
            _: &str,
        ) -> std::result::Result<Vec<String>, crate::http::LookupFailed> {
            Err(crate::http::LookupFailed)
        }
    }
}
