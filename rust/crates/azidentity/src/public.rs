//! MSAL v1.8.0's public client flows that azidentity's `InteractiveBrowserCredential` and
//! `DeviceCodeCredential` run (ADR-020: the user's browser and the device code prompt are the
//! documented behaviour of the settings): `AcquireTokenInteractive` (PKCE code verifier, a
//! loopback server on `localhost`, `github.com/pkg/browser`'s `OpenURL`, the `form_post`
//! reply, the authorization code grant) and `AcquireTokenByDeviceCode` (the device code
//! request, the prompt `fmt.Println(message)` on stdout, polling until the code expires).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::msal::{
    Authority, CallKind, Fail, MResult, MsalErr, State, custom_object, decode_error, fail,
    form_post, scope_param, str_member, token_response,
};
use crate::pipeline::Pipeline;

const OK_PAGE: &str = "\n<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\" />\n    <title>Authentication Complete</title>\n</head>\n<body>\n    <p>Authentication complete. You can return to the application. Feel free to close this browser tab.</p>\n    <p><strong>For your security:</strong> Do not share the contents of this page, the address bar, or take screenshots.</p>\n</body>\n</html>\n";

const FAIL_PAGE: &str = "\n<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\" />\n    <title>Authentication Failed</title>\n</head>\n<body>\n\t<p>Authentication failed. You can return to the application. Feel free to close this browser tab.</p>\n\t<p>Error details: error {e} error_description: {d}</p>\n</body>\n</html>\n";

const GET_PAGE: &str = "\n<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\" />\n    <title>Authentication Failed</title>\n</head>\n<body>\n    <p>Authentication failed. The response was received via a GET operation, which is not supported.</p>\n    <p>You can return to the application. Feel free to close this browser tab.</p>\n</body>\n</html>\n";

fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `codeVerifier`.
fn code_verifier() -> (String, String) {
    let mut b = [0u8; 32];
    let _ = getrandom::fill(&mut b);
    let cv = b64url(&b);
    let challenge = b64url(&Sha256::digest(cv.as_bytes()));
    (cv, challenge)
}

/// `html.EscapeString`.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
}

/// One request to the loopback server: method and form body.
struct Incoming {
    method: String,
    body: Vec<u8>,
    content_type: String,
}

fn read_request(s: &mut TcpStream) -> Option<Incoming> {
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let mut r = BufReader::new(s.try_clone().ok()?);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let method = line.split(' ').next()?.to_string();
    let mut len = 0usize;
    let mut content_type = String::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            break;
        }
        let h = h.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "content-length" {
                len = v.trim().parse().unwrap_or(0);
            } else if k == "content-type" {
                content_type = v.trim().to_string();
            }
        }
    }
    let mut body = vec![0u8; len.min(1 << 20)];
    r.read_exact(&mut body).ok()?;
    Some(Incoming {
        method,
        body,
        content_type,
    })
}

fn respond(s: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let extra = if content_type.starts_with("text/plain") {
        "X-Content-Type-Options: nosniff\r\n"
    } else {
        ""
    };
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

/// The loopback server's `handler` for one request: `Some(result)` once the sign-in ended.
fn handle(s: &mut TcpStream, state: &str) -> Option<Result<String, String>> {
    let req = read_request(s)?;
    if req.method != "POST" {
        respond(
            s,
            "405 Method Not Allowed",
            "text/html; charset=utf-8",
            GET_PAGE,
        );
        return Some(Err(
            "response was received via a GET operation, which is not supported".into(),
        ));
    }
    let form = if req.content_type.split(';').next().is_some_and(|m| {
        m.trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    }) {
        let text = String::from_utf8_lossy(&req.body).into_owned();
        match gohttp::url::parse_query(&text) {
            Ok((v, None)) => v,
            Ok((_, Some(e))) | Err(gohttp::Error::Go(e)) | Err(gohttp::Error::Unsupported(e)) => {
                let t = format!("failed to parse form data: {e}");
                respond(
                    s,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    &format!("{t}\n"),
                );
                return Some(Err(t));
            }
        }
    } else {
        gohttp::url::Values::new()
    };
    let get = |k: &str| gohttp::url::values_get(&form, k).to_string();
    let error = get("error");
    if !error.is_empty() {
        let desc = html_escape(&get("error_description"));
        let page = FAIL_PAGE
            .replace("{e}", &html_escape(&error))
            .replace("{d}", &desc);
        respond(s, "200 OK", "text/html; charset=utf-8", &page);
        return Some(Err(desc));
    }
    let resp_state = get("state");
    let err500 = |s: &mut TcpStream, t: String| {
        respond(
            s,
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            &format!("{t}\n"),
        );
        Some(Err(t))
    };
    if resp_state.is_empty() {
        return err500(s, "server didn't send OAuth state".into());
    }
    if resp_state != state {
        return err500(
            s,
            format!("mismatched OAuth state, req({state}), resp({resp_state})"),
        );
    }
    let code = get("code");
    if code.is_empty() {
        return err500(s, "authorization code missing in response".into());
    }
    respond(s, "200 OK", "text/html; charset=utf-8", OK_PAGE);
    Some(Ok(code))
}

/// `local.New(state, 0)`: a listener on `localhost` (ten tries), `http://localhost:<port>`.
fn listen() -> std::result::Result<(TcpListener, String), String> {
    let mut last = String::new();
    for _ in 0..10 {
        match TcpListener::bind(("localhost", 0)) {
            Ok(l) => {
                let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
                return Ok((l, format!("http://localhost:{port}")));
            }
            Err(e) => {
                last = format!(
                    "listen tcp localhost:0: {}",
                    gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string())
                );
            }
        }
    }
    Err(last)
}

/// `AcquireTokenInteractive` for a public client (no login hint, redirect URL or claims:
/// go-mssqldb sets none).
pub(crate) fn interactive(
    p: &Pipeline,
    state: &State,
    a: &Authority,
    client_id: &str,
    scopes: &[String],
    open: &dyn Fn(&str) -> std::result::Result<(), String>,
) -> MResult<crate::msal::TokenResult> {
    let (cv, challenge) = code_verifier();
    let req_state = crate::msal::uuid4();
    let (listener, redirect) = listen().map_err(|e| Fail::Go(MsalErr::plain(e)))?;
    let endpoints = state.resolve(p, a)?;
    let mut base = gohttp::url::parse(&endpoints.authorization)
        .map_err(|e| Fail::Go(MsalErr::plain(crate::Error::from(e).to_string())))?;
    let mut v = gohttp::url::Values::new();
    gohttp::url::values_add(&mut v, "client_id", client_id);
    gohttp::url::values_add(&mut v, "response_type", "code");
    gohttp::url::values_add(&mut v, "redirect_uri", &redirect);
    gohttp::url::values_add(&mut v, "scope", &scope_param(scopes));
    gohttp::url::values_add(&mut v, "state", &req_state);
    gohttp::url::values_add(&mut v, "code_challenge", &challenge);
    gohttp::url::values_add(&mut v, "code_challenge_method", "S256");
    gohttp::url::values_add(&mut v, "prompt", "select_account");
    gohttp::url::values_add(&mut v, "response_mode", "form_post");
    base.raw_query = gohttp::url::values_encode(&v);
    open(&base.string()).map_err(|e| Fail::Go(MsalErr::plain(e)))?;
    let code = loop {
        let Ok((mut s, _)) = listener.accept() else {
            continue;
        };
        if let Some(r) = handle(&mut s, &req_state) {
            break r.map_err(|e| Fail::Go(MsalErr::plain(e)))?;
        }
    };
    drop(listener);
    let mut qv = BTreeMap::new();
    qv.insert("grant_type".to_string(), "authorization_code".to_string());
    qv.insert("code".to_string(), code);
    qv.insert("code_verifier".to_string(), cv);
    qv.insert("redirect_uri".to_string(), redirect);
    qv.insert("client_id".to_string(), client_id.to_string());
    qv.insert("client_info".to_string(), "1".to_string());
    qv.insert("scope".to_string(), scope_param(scopes));
    let resp = form_post(p, &endpoints.token, &qv)?;
    token_response(&resp, scopes)
}

/// `AcquireTokenByDeviceCode`, the prompt, then `DeviceCode.AuthenticationResult`.
pub(crate) fn device_code(
    p: &Pipeline,
    state: &State,
    a: &Authority,
    client_id: &str,
    scopes: &[String],
    prompt: &dyn Fn(&str),
) -> MResult<crate::msal::TokenResult> {
    let endpoints = state.resolve(p, a)?;
    let mut qv = BTreeMap::new();
    qv.insert("client_id".to_string(), client_id.to_string());
    qv.insert("scope".to_string(), scope_param(scopes));
    let resp = form_post(p, &endpoints.device_code(), &qv)?;
    let k = CallKind::Form;
    let t = "accesstokens.DeviceCodeResponse";
    let m = custom_object(&resp, k, t)?;
    let device = str_member(&resp, k, &m, t, "device_code")?;
    for f in [
        "user_code",
        "verification_uri",
        "error",
        "suberror",
        "error_description",
        "correlation_id",
        "claims",
    ] {
        str_member(&resp, k, &m, t, f)?;
    }
    let message = str_member(&resp, k, &m, t, "message")?;
    let expires_in =
        crate::jsonv::int64(&m, t, "expires_in").map_err(|e| decode_error(&resp, k, &e))?;
    crate::jsonv::int64(&m, t, "interval").map_err(|e| decode_error(&resp, k, &e))?;
    let expires =
        Instant::now() + Duration::from_secs(u64::try_from(expires_in.max(0)).unwrap_or(0));
    prompt(&message);
    let mut interval = Duration::from_millis(50);
    loop {
        let now = Instant::now();
        if now >= expires {
            return fail("context deadline exceeded");
        }
        std::thread::sleep(interval.min(expires.saturating_duration_since(now)));
        if Instant::now() >= expires {
            return fail("context deadline exceeded");
        }
        interval += interval * 2;
        interval = interval.min(Duration::from_secs(5));
        let mut qv = BTreeMap::new();
        qv.insert("grant_type".to_string(), "device_code".to_string());
        qv.insert("device_code".to_string(), device.clone());
        qv.insert("client_id".to_string(), client_id.to_string());
        qv.insert("client_info".to_string(), "1".to_string());
        qv.insert("scope".to_string(), scope_param(scopes));
        match form_post(p, &endpoints.token, &qv) {
            Ok(r) => return token_response(&r, scopes),
            Err(Fail::Go(e))
                if e.resp
                    .as_ref()
                    .is_some_and(|r| r.status_code == 400 && is_wait(&r.body)) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// `isWaitDeviceCodeErr`.
fn is_wait(body: &[u8]) -> bool {
    match crate::jsonv::object(body, "oauth.deviceCodeError") {
        Ok(Some(m)) => matches!(
            crate::jsonv::string(&m, "", "error").as_deref(),
            Ok("authorization_pending") | Ok("slow_down")
        ),
        _ => false,
    }
}

/// `github.com/pkg/browser`'s `OpenURL`.
pub(crate) fn open_url(url: &str) -> std::result::Result<(), String> {
    os_open_url(url)
}

/// pkg/browser `runCmd(prog, url)`: `exec.Command(prog, url)` with stdout and stderr set to
/// tbls' own, then `Run()`.
#[cfg(unix)]
fn run_cmd(prog: &str, url: &str) -> std::result::Result<(), String> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    let path = match goexec::command_path(prog, &path_env) {
        Ok(p) => p,
        Err(goexec::Error::Go(t)) | Err(goexec::Error::Unsupported(t)) => return Err(t),
    };
    let argv = vec![prog.as_bytes().to_vec(), url.as_bytes().to_vec()];
    let env = goexec::go_environ(&goexec::startup_environ(), &[]);
    let spec = goexec::Spec {
        path: path.as_bytes(),
        argv: &argv,
        env: &env,
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Inherit,
        stderr: goexec::Stderr::Inherit,
        timeout: None,
    };
    match goexec::run_spec(&spec) {
        Ok(f) => match f.wait_error() {
            None => Ok(()),
            Some(e) => Err(e),
        },
        Err(goexec::StartError::Go(t)) | Err(goexec::StartError::Unsupported(t)) => Err(t),
        Err(goexec::StartError::Errno(n)) => Err(format!(
            "fork/exec {path}: {}",
            gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"))
        )),
    }
}

/// pkg/browser `openBrowser` on Linux and the BSDs.
#[cfg(all(unix, not(target_os = "macos")))]
fn os_open_url(url: &str) -> std::result::Result<(), String> {
    let providers = ["xdg-open", "x-www-browser", "www-browser"];
    let path_env = std::env::var("PATH").unwrap_or_default();
    for p in providers {
        if goexec::look_path(p, &path_env).1.is_none() {
            return run_cmd(p, url);
        }
    }
    Err(format!(
        "exec: \"{}\": executable file not found in $PATH",
        providers.join(",")
    ))
}

/// pkg/browser `openBrowser` on macOS.
#[cfg(target_os = "macos")]
fn os_open_url(url: &str) -> std::result::Result<(), String> {
    run_cmd("open", url)
}

/// pkg/browser `openBrowser` on Windows: `windows.ShellExecute(0, "", url, "", "", SW_SHOWNORMAL)`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn os_open_url(url: &str) -> std::result::Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let file: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-terminated UTF-16 file argument; the other pointers are NULL as in Go.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            std::ptr::null(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (r as usize) > 32 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    Err(gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string()))
}

#[cfg(not(any(unix, windows)))]
fn os_open_url(_url: &str) -> std::result::Result<(), String> {
    Err(format!(
        "openBrowser: unsupported operating system: {}",
        std::env::consts::OS
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_is_pkce_s256() {
        let (cv, ch) = code_verifier();
        assert_eq!(cv.len(), 43);
        assert_eq!(ch, b64url(&Sha256::digest(cv.as_bytes())));
    }

    #[test]
    fn loopback_server_takes_the_form_post() {
        let (l, redirect) = listen().unwrap_or_else(|e| panic!("{e}"));
        let port = redirect.rsplit(':').next().unwrap_or_default().to_string();
        let t = std::thread::spawn(move || {
            let mut s =
                TcpStream::connect(format!("127.0.0.1:{port}")).unwrap_or_else(|e| panic!("{e}"));
            let body = "code=abc&state=st";
            let _ = write!(
                s,
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        });
        let (mut s, _) = l.accept().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(handle(&mut s, "st"), Some(Ok("abc".to_string())));
        drop(s);
        let page = t.join().unwrap_or_default();
        assert!(page.starts_with("HTTP/1.1 200 OK"));
        assert!(page.contains("Authentication complete."));
    }

    #[test]
    fn device_code_waits() {
        assert!(is_wait(br#"{"error":"authorization_pending"}"#));
        assert!(is_wait(br#"{"error":"slow_down"}"#));
        assert!(!is_wait(br#"{"error":"expired_token"}"#));
    }
}
