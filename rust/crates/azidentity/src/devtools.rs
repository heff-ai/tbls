//! azidentity v1.14.1's developer-tool credentials (ADR-020: the programs the user installed
//! and signed in with): `AzureCLICredential` (`az account get-access-token`),
//! `AzureDeveloperCLICredential` (`azd auth token`) and `AzurePowerShellCredential`
//! (`pwsh` / `powershell.exe` with Az.Accounts), run as `shellExec` runs them:
//! `/bin/sh -c <command>` in `/bin` (windows: `cmd.exe` with the command line `/c <command>`
//! in `%SYSTEMROOT%`), the process environment, stdout captured, stderr into a buffer, a 10 s
//! deadline that kills the shell, and `WaitDelay` 100 ms (a child that exits while a
//! grandchild keeps stdout open: its output is used when there is any).
//!
//! The token never leaves memory; the tools' error output is put into the error text exactly
//! as Go does (it is what the tool printed for the user).

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::{Getenv, getenv};

pub(crate) const CRED_AZ: &str = "AzureCLICredential";
pub(crate) const CRED_AZD: &str = "AzureDeveloperCLICredential";
pub(crate) const CRED_PWSH: &str = "AzurePowerShellCredential";
const NO_AZ_ACCOUNT_MODULE: &str = "Az.Accounts module not found";
const CLI_TIMEOUT: Duration = Duration::from_secs(10);
const WAIT_DELAY: Duration = Duration::from_millis(100);

/// Why a developer-tool credential failed.
#[derive(Debug, Clone)]
pub(crate) enum ToolErr {
    /// `newCredentialUnavailableError(cred, msg)`.
    Unavailable(String),
    /// `newAuthenticationFailedError(cred, msg, nil)`.
    AuthFailed(String),
    /// Any other error (its whole text).
    Other(String),
}

/// What `shellExec` runs; tests substitute their own (as azidentity's tests set `exec`).
pub(crate) type Executor = fn(
    cred: &str,
    command: &str,
    env: &[(String, String)],
) -> std::result::Result<Vec<u8>, ToolErr>;

/// The `exec.ExitError` / start error of a finished command.
struct RunOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// `err.Error()`; `None` on success.
    err: Option<String>,
    /// `ExitError.ExitCode()` when the error is an `*exec.ExitError`.
    exit_code: Option<i32>,
    /// `errors.Is(err, exec.ErrWaitDelay)`.
    wait_delay: bool,
}

/// The process environment as `os.Environ()` returns it (startup order, first entry of a
/// name kept), for `cmd.Env`.
fn process_environ() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let env = goexec::go_environ(&goexec::startup_environ(), &[]);
    let (env, _) = goexec::dedup_env(&env);
    env.into_iter()
        .filter_map(|e| {
            let i = e.iter().position(|&c| c == b'=')?;
            let (k, v) = (e.get(..i)?, e.get(i + 1..)?);
            Some((os_string(k), os_string(v)))
        })
        .collect()
}

#[cfg(unix)]
fn os_string(b: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(b).to_os_string()
}

#[cfg(not(unix))]
fn os_string(b: &[u8]) -> std::ffi::OsString {
    String::from_utf8_lossy(b).into_owned().into()
}

/// `buildCmd` (Unix): `exec.CommandContext(ctx, "/bin/sh", "-c", command)`, `Dir = "/bin"`.
#[cfg(not(windows))]
fn build_cmd(
    _cred: &str,
    command: &str,
    _env: Getenv<'_>,
) -> std::result::Result<Command, ToolErr> {
    let mut c = Command::new("/bin/sh");
    c.arg("-c").arg(command).current_dir("/bin");
    Ok(c)
}

/// `buildCmd` (windows): `cmd.exe` found on `PATH`, `Dir = %SYSTEMROOT%`, the command line
/// `/c <command>`.
#[cfg(windows)]
fn build_cmd(cred: &str, command: &str, env: Getenv<'_>) -> std::result::Result<Command, ToolErr> {
    use std::os::windows::process::CommandExt;
    let dir = getenv(env, "SYSTEMROOT");
    if dir.is_empty() {
        return Err(ToolErr::Unavailable(format!(
            "{cred}: environment variable \"SYSTEMROOT\" has no value"
        )));
    }
    let path = match goexec::look_path("cmd.exe", &getenv(env, "PATH")) {
        (p, None) => p,
        (_, Some(e)) => return Err(ToolErr::AuthFailed(e)),
    };
    let mut c = Command::new(path);
    c.raw_arg(format!("/c {command}")).current_dir(dir);
    Ok(c)
}

/// `cmd.Output()` with `cmd.Env = os.Environ()`, stderr into a buffer, the 10 s context and
/// `WaitDelay`.
fn run(mut cmd: Command) -> RunOutcome {
    cmd.env_clear()
        .envs(process_environ())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let program = cmd.get_program().to_string_lossy().into_owned();
            let text = match e.kind() {
                std::io::ErrorKind::NotFound
                    if cmd.get_current_dir().is_some_and(|d| !d.exists()) =>
                {
                    format!(
                        "chdir {}: {}",
                        cmd.get_current_dir()
                            .map(|d| d.display().to_string())
                            .unwrap_or_default(),
                        gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string())
                    )
                }
                _ => format!(
                    "fork/exec {program}: {}",
                    gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string())
                ),
            };
            return RunOutcome {
                stdout: Vec::new(),
                stderr: Vec::new(),
                err: Some(text),
                exit_code: None,
                wait_delay: false,
            };
        }
    };
    let reader = |r: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let mut chunk = [0u8; 8192];
                loop {
                    match r.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                            let _ = tx.send(chunk.get(..n).unwrap_or_default().to_vec());
                        }
                    }
                }
            }
            drop(tx);
            buf
        });
        rx
    };
    let out_rx = reader(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let err_rx = reader(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    let deadline = Instant::now() + CLI_TIMEOUT;
    let mut killed = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {}
            Err(_) => break None,
        }
        if !killed && Instant::now() >= deadline {
            let _ = child.kill();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Wait for EOF on both pipes, at most WaitDelay after the child exited (or the kill).
    let drain = |rx: std::sync::mpsc::Receiver<Vec<u8>>, until: Instant| -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(b) => buf.extend_from_slice(&b),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return (buf, true),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return (buf, false),
            }
        }
    };
    let until = Instant::now() + WAIT_DELAY;
    let (stdout, out_eof) = drain(out_rx, until);
    let (stderr, err_eof) = drain(err_rx, until);
    let state_err = status
        .as_ref()
        .filter(|s| !s.success())
        .map(|s| gosys::process::process_state_text(s).unwrap_or_else(|| s.to_string()));
    let exit_code = status
        .as_ref()
        .filter(|s| !s.success())
        .map(|s| s.code().unwrap_or(-1));
    let (err, wait_delay) = match state_err {
        Some(t) => (Some(t), false),
        None if killed => (Some("context deadline exceeded".to_string()), false),
        None if !(out_eof && err_eof) => (
            Some("exec: WaitDelay expired before I/O complete".to_string()),
            true,
        ),
        None => (None, false),
    };
    RunOutcome {
        stdout,
        stderr,
        err,
        exit_code,
        wait_delay,
    }
}

/// `shellExec`.
pub(crate) fn shell_exec(
    cred: &str,
    command: &str,
    env: Getenv<'_>,
) -> std::result::Result<Vec<u8>, ToolErr> {
    let cmd = build_cmd(cred, command, env)?;
    let o = run(cmd);
    if o.wait_delay && !o.stdout.is_empty() {
        return Ok(o.stdout);
    }
    let Some(err) = o.err else {
        return Ok(o.stdout);
    };
    let stderr = String::from_utf8_lossy(&o.stderr);
    let mut msg = stderr.trim_matches(['\r', '\n']).to_string();
    if o.exit_code == Some(127) || msg.contains("' is not recognized") {
        return Err(ToolErr::Unavailable(format!(
            "{cred}: executable not found on path"
        )));
    }
    match cred {
        CRED_AZD => msg = extract_azd_error(&msg),
        CRED_PWSH => {
            if msg.contains("Connect-AzAccount") {
                msg = r#"Please run "Connect-AzAccount" to set up an account"#.to_string();
            }
            if msg.contains(NO_AZ_ACCOUNT_MODULE) {
                msg = NO_AZ_ACCOUNT_MODULE.to_string();
            }
        }
        _ => {}
    }
    if msg.is_empty() {
        msg = err;
    }
    Err(ToolErr::AuthFailed(msg))
}

/// `extractAzdError`.
fn extract_azd_error(msg: &str) -> String {
    let mut fallback = String::new();
    for line in msg.split('\n') {
        let line = line.trim();
        if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(line) {
            if let Some(Value::String(e)) = go_field(&o, "error")
                && !e.is_empty()
            {
                return e.clone();
            }
            if fallback.is_empty()
                && let Some(Value::Object(d)) = go_field(&o, "data")
                && let Some(Value::String(m)) = go_field(d, "message")
            {
                let m = m.trim();
                if !m.is_empty() {
                    fallback = m.to_string();
                }
            }
        }
    }
    if !fallback.is_empty() {
        return fallback;
    }
    msg.to_string()
}

/// encoding/json's field lookup: the exact name, else a case-insensitive match (the last
/// member of a name wins).
fn go_field<'a>(o: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    let mut found = None;
    for (k, v) in o {
        if k.eq_ignore_ascii_case(name) || crate::gostr::equal_fold_ascii(k, name) {
            found = Some(v);
        }
    }
    found
}

/// `json.Unmarshal(b, &struct{...})` for the tools' output: the members as Go reads them,
/// or Go's error text (syntax errors exactly; a member of another JSON type as
/// `json: cannot unmarshal <kind> into Go struct field .<name> of type <type>`).
fn decode_fields(b: &[u8], fields: &[(&str, Kind)]) -> std::result::Result<Vec<Value>, String> {
    gojson::check_valid(b)?;
    let v: Value = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    let mut out = vec![Value::Null; fields.len()];
    let Value::Object(o) = v else {
        if v.is_null() {
            return Ok(out);
        }
        return Err(format!(
            "json: cannot unmarshal {} into Go value of type struct {{ ... }}",
            kind_name(&v)
        ));
    };
    for (i, (name, kind)) in fields.iter().enumerate() {
        let Some(x) = go_field(&o, name) else {
            continue;
        };
        let ok = match (kind, x) {
            (_, Value::Null) => true,
            (Kind::Str, Value::String(_)) => true,
            (Kind::Int, Value::Number(n)) => n.is_i64(),
            _ => false,
        };
        if !ok {
            let ty = match kind {
                Kind::Str => "string",
                Kind::Int => "int64",
            };
            let what = match x {
                Value::Number(n) => format!("number {n}"),
                other => kind_name(other).to_string(),
            };
            return Err(format!(
                "json: cannot unmarshal {what} into Go struct field .{name} of type {ty}"
            ));
        }
        if let Some(slot) = out.get_mut(i) {
            *slot = x.clone();
        }
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum Kind {
    Str,
    Int,
}

fn kind_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// `validScope`.
fn valid_scope(scope: &str) -> bool {
    scope
        .chars()
        .all(|r| alphanumeric(r) || matches!(r, '.' | '-' | '_' | '/' | ':'))
}

/// A developer-tool credential (the options go-mssqldb and `DefaultAzureCredential` set).
pub(crate) struct Tool {
    pub(crate) cred: &'static str,
    pub(crate) tenant: String,
    pub(crate) in_default_chain: bool,
    pub(crate) exec: Option<Executor>,
}

fn exec(t: &Tool, command: &str, env: Getenv<'_>) -> std::result::Result<Vec<u8>, ToolErr> {
    match t.exec {
        Some(f) => {
            let pairs: Vec<(String, String)> = Vec::new();
            f(t.cred, command, &pairs)
        }
        None => shell_exec(t.cred, command, env),
    }
}

/// `alphanumeric` of azidentity (ASCII letters and digits).
fn alphanumeric(r: char) -> bool {
    r.is_ascii_alphanumeric()
}

/// `NewAzureCLICredential`'s subscription check (go-mssqldb sets no subscription).
pub(crate) fn check_subscription(sub: &str) -> std::result::Result<(), String> {
    if sub
        .chars()
        .all(|r| alphanumeric(r) || matches!(r, '-' | '_' | ' ' | '.'))
    {
        return Ok(());
    }
    Err(format!(
        "{CRED_AZ}: Subscription {} contains invalid characters. If this is the name of a subscription, use its ID instead",
        crate::gostr::quote(sub)
    ))
}

/// `GetToken` of the three tools: the access token, or the error (`unavailableIfInDAC`
/// applied).
pub(crate) fn get_token(
    t: &Tool,
    scope: &str,
    env: Getenv<'_>,
) -> std::result::Result<String, ToolErr> {
    let r = get_token_inner(t, scope, env);
    match r {
        Err(ToolErr::Unavailable(m)) => Err(ToolErr::Unavailable(m)),
        Err(e) if t.in_default_chain => Err(ToolErr::Unavailable(match e {
            ToolErr::AuthFailed(m) => crate::creds::auth_failed_text(t.cred, &m),
            ToolErr::Other(m) | ToolErr::Unavailable(m) => m,
        })),
        other => {
            if other.is_ok() {
                crate::azlog::write(
                    crate::azlog::AUTHENTICATION,
                    &format!(
                        "{}.GetToken() acquired a token for scope {}",
                        t.cred,
                        crate::gostr::quote(scope)
                    ),
                );
            }
            other
        }
    }
}

fn get_token_inner(t: &Tool, scope: &str, env: Getenv<'_>) -> std::result::Result<String, ToolErr> {
    if !valid_scope(scope) {
        return Err(ToolErr::Other(format!(
            "{}.GetToken(): invalid scope {}",
            t.cred,
            crate::gostr::quote(scope)
        )));
    }
    let resource = scope.strip_suffix("/.default").unwrap_or(scope);
    match t.cred {
        CRED_AZ => {
            let mut command = format!("az account get-access-token -o json --resource {resource}");
            if !t.tenant.is_empty() {
                command.push_str(&format!(" --tenant {}", t.tenant));
            }
            let b = exec(t, &command, env)?;
            let f = decode_fields(
                &b,
                &[
                    ("accessToken", Kind::Str),
                    ("expires_on", Kind::Int),
                    ("expiresOn", Kind::Str),
                ],
            )
            .map_err(ToolErr::Other)?;
            let token = f.first().map(s).unwrap_or_default();
            let expires_on = f.get(1).and_then(Value::as_i64).unwrap_or(0);
            if expires_on == 0 {
                let e = f.get(2).map(s).unwrap_or_default();
                let local = tbls_expr::gotime::process_local();
                if let Err(err) = tbls_expr::gotime::parse_in_location(
                    b"2006-01-02 15:04:05.999999",
                    e.as_bytes(),
                    &local,
                ) {
                    return Err(ToolErr::Other(format!(
                        "{CRED_AZ}: error parsing token expiration time {}: {err}",
                        crate::gostr::quote(&e)
                    )));
                }
            }
            Ok(token)
        }
        CRED_AZD => {
            // `--scope` for each scope; the scope is checked before the tenant.
            let mut command = format!("azd auth token -o json --no-prompt --scope {scope}");
            if !t.tenant.is_empty() {
                command.push_str(&format!(" --tenant-id {}", t.tenant));
            }
            let b = exec(t, &command, env)?;
            let f = decode_fields(&b, &[("token", Kind::Str), ("expiresOn", Kind::Str)])
                .map_err(ToolErr::Other)?;
            let e = f.get(1).map(s).unwrap_or_default();
            if let Err(err) = tbls_expr::gotime::parse(b"2006-01-02T15:04:05Z", e.as_bytes()) {
                return Err(ToolErr::Other(format!(
                    "error parsing token expiration time {}: {err}",
                    crate::gostr::quote(&e)
                )));
            }
            Ok(f.first().map(s).unwrap_or_default())
        }
        _ => {
            let script = pwsh_script(resource, &t.tenant);
            let exe = pwsh_exe(env);
            let command = format!(
                "{exe} -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand {}",
                base64_utf16le(&script)
            );
            let b = exec(t, &command, env)?;
            let f = decode_fields(&b, &[("Token", Kind::Str), ("ExpiresOn", Kind::Int)])
                .map_err(ToolErr::Other)?;
            Ok(f.first().map(s).unwrap_or_default())
        }
    }
}

#[cfg(windows)]
fn pwsh_exe(env: Getenv<'_>) -> &'static str {
    match goexec::look_path("pwsh.exe", &getenv(env, "PATH")) {
        (_, None) => "pwsh.exe",
        _ => "powershell.exe",
    }
}

#[cfg(not(windows))]
fn pwsh_exe(env: Getenv<'_>) -> &'static str {
    let _ = getenv(env, "PATH");
    "pwsh"
}

/// The script `AzurePowerShellCredential.GetToken` runs (byte for byte, tabs included).
fn pwsh_script(resource: &str, tenant: &str) -> String {
    format!(
        "
$ErrorActionPreference = 'Stop'
[version]$minimumVersion = '2.2.0'

$mod = Import-Module Az.Accounts -MinimumVersion $minimumVersion -PassThru -ErrorAction SilentlyContinue

if (-not $mod) {{
    Write-Error '{NO_AZ_ACCOUNT_MODULE}'
}}

$params = @{{
    ResourceUrl   = '{resource}'
\tWarningAction = 'Ignore'
}}

# Only force AsSecureString for Az.Accounts versions > 2.17.0 and < 5.0.0 which return plain text token by default.
# Newer Az.Accounts versions return SecureString token by default and no longer use AsSecureString parameter.
if ($mod.Version -ge [version]'2.17.0' -and $mod.Version -lt [version]'5.0.0') {{
    $params['AsSecureString'] = $true
}}

$tenantId = '{tenant}'
if ($tenantId.Length -gt 0) {{
    $params['TenantId'] = '{tenant}'
}}

$token = Get-AzAccessToken @params

$customToken = New-Object -TypeName psobject

# The following .NET interop pattern is supported in all PowerShell versions and safely converts SecureString to plain text.
if ($token.Token -is [System.Security.SecureString]) {{
    $ssPtr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($token.Token)
    try {{
        $plainToken = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ssPtr)
    }} finally {{
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ssPtr)
    }}
    $customToken | Add-Member -MemberType NoteProperty -Name Token -Value $plainToken
}} else {{
    $customToken | Add-Member -MemberType NoteProperty -Name Token -Value $token.Token
}}
$customToken | Add-Member -MemberType NoteProperty -Name ExpiresOn -Value $token.ExpiresOn.ToUnixTimeSeconds()

$jsonToken = $customToken | ConvertTo-Json
return $jsonToken
"
    )
}

/// `base64EncodeUTF16LE`.
fn base64_utf16le(text: &str) -> String {
    let mut buf = Vec::with_capacity(text.len() * 2);
    for u in text.encode_utf16() {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    crate::cert::b64_std(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn tool(cred: &'static str, exec: Executor) -> Tool {
        Tool {
            cred,
            tenant: String::new(),
            in_default_chain: false,
            exec: Some(exec),
        }
    }

    #[test]
    fn az_command_and_token() {
        fn ex(
            _: &str,
            command: &str,
            _: &[(String, String)],
        ) -> std::result::Result<Vec<u8>, ToolErr> {
            assert_eq!(
                command,
                "az account get-access-token -o json --resource https://database.windows.net/"
            );
            Ok(br#"{"accessToken":"tok","expiresOn":"2030-01-02 03:04:05.000000","expires_on":1893553445}"#.to_vec())
        }
        let t = tool(CRED_AZ, ex);
        let r = get_token(&t, "https://database.windows.net//.default", &no_env);
        assert_eq!(r.ok().as_deref(), Some("tok"));
    }

    #[test]
    fn az_bad_expiry_is_gos_error() {
        fn ex(_: &str, _: &str, _: &[(String, String)]) -> std::result::Result<Vec<u8>, ToolErr> {
            Ok(br#"{"accessToken":"tok","expiresOn":"soon"}"#.to_vec())
        }
        let t = tool(CRED_AZ, ex);
        match get_token(&t, "https://x/.default", &no_env) {
            Err(ToolErr::Other(m)) => assert_eq!(
                m,
                r#"AzureCLICredential: error parsing token expiration time "soon": parsing time "soon" as "2006-01-02 15:04:05.999999": cannot parse "soon" as "2006""#
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn azd_command_and_errors() {
        fn ex(
            _: &str,
            command: &str,
            _: &[(String, String)],
        ) -> std::result::Result<Vec<u8>, ToolErr> {
            assert_eq!(
                command,
                "azd auth token -o json --no-prompt --scope https://x/.default --tenant-id t1"
            );
            Ok(br#"{"token":"tok","expiresOn":"2030-01-02T03:04:05Z"}"#.to_vec())
        }
        let mut t = tool(CRED_AZD, ex);
        t.tenant = "t1".into();
        assert_eq!(
            get_token(&t, "https://x/.default", &no_env).ok().as_deref(),
            Some("tok")
        );
        assert_eq!(extract_azd_error("x\n{\"error\":\"bad\"}\n"), "bad");
        assert_eq!(extract_azd_error("{\"data\":{\"message\":\" m \"}}"), "m");
    }

    #[test]
    fn default_chain_makes_failures_unavailable() {
        fn ex(
            cred: &str,
            _: &str,
            _: &[(String, String)],
        ) -> std::result::Result<Vec<u8>, ToolErr> {
            assert_eq!(cred, CRED_PWSH);
            Err(ToolErr::AuthFailed(NO_AZ_ACCOUNT_MODULE.into()))
        }
        let mut t = tool(CRED_PWSH, ex);
        t.in_default_chain = true;
        match get_token(&t, "https://x/.default", &no_env) {
            Err(ToolErr::Unavailable(m)) => assert_eq!(
                m,
                "AzurePowerShellCredential: Az.Accounts module not found. To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#azure-pwsh"
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn invalid_scope() {
        fn ex(_: &str, _: &str, _: &[(String, String)]) -> std::result::Result<Vec<u8>, ToolErr> {
            Ok(Vec::new())
        }
        let t = tool(CRED_AZ, ex);
        match get_token(&t, "a b", &no_env) {
            Err(ToolErr::Other(m)) => {
                assert_eq!(m, r#"AzureCLICredential.GetToken(): invalid scope "a b""#)
            }
            other => panic!("{other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn shell_exec_runs_in_bin_and_maps_exit_codes() {
        let r = shell_exec(CRED_AZ, "pwd -P", &no_env);
        let bin = std::fs::canonicalize("/bin")
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        assert_eq!(
            r.ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_string()),
            Some(bin)
        );
        match shell_exec(CRED_AZ, "exit 127", &no_env) {
            Err(ToolErr::Unavailable(m)) => {
                assert_eq!(m, "AzureCLICredential: executable not found on path")
            }
            other => panic!("{other:?}"),
        }
        match shell_exec(CRED_AZ, "echo 'Please run az login' >&2; exit 1", &no_env) {
            Err(ToolErr::AuthFailed(m)) => assert_eq!(m, "Please run az login"),
            other => panic!("{other:?}"),
        }
        match shell_exec(CRED_AZ, "exit 3", &no_env) {
            Err(ToolErr::AuthFailed(m)) => assert_eq!(m, "exit status 3"),
            other => panic!("{other:?}"),
        }
        // A grandchild keeping stdout open: the output is used after WaitDelay.
        let started = Instant::now();
        let r = shell_exec(CRED_AZ, "echo out; (sleep 3 &) ; exit 0", &no_env);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            r.ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .as_deref(),
            Some("out")
        );
    }
}
