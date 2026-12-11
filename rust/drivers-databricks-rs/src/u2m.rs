//! databricks-sql-go v1.19.0 `auth/oauth/u2m` (`authType=OauthU2M`): browser sign-in with a
//! local callback server, PKCE and golang.org/x/oauth2's authorization-code exchange and
//! refresh (ADR-020: the browser is opened as `github.com/pkg/browser` does, through the
//! platform opener, never a shell).
//!
//! `NewAuthenticator` (when the connector is made): the cloud from the host, the OAuth
//! endpoint (`oauth.GetEndpoint`), scopes (`offline_access` and `sql`, or the Azure
//! `user_impersonation` scope). The first `Authenticate`: a random state, a PKCE verifier,
//! a listener on `localhost:8030`, `Open URL in Browser to Continue: <url>` on stdout, the
//! browser, then the first callback (2 minutes at most) and the code exchange. Later
//! requests reuse the token and refresh it with its refresh token when it expires.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use datasource_rs::neturl;
use schema_rs::{Error, Result};

use crate::env::{ClientKind, Env, HttpRequest};
use crate::goutil::base64_std;

const AZURE_CLIENT_ID: &str = "96eecda7-19ea-49cc-abb5-240097d554f5";
const CLIENT_ID: &str = "databricks-sql-connector";
const REDIRECT: &str = "localhost:8030";

fn go(m: impl Into<String>) -> Error {
    Error::Go(m.into())
}

/// The Azure tenant of `oauth.GetScopes` (`azureTenants[GetAzureDnsZone(host)]`).
fn azure_tenant(host: &str) -> &'static str {
    for (zone, tenant) in [
        (
            ".dev.azuredatabricks.net",
            "62a912ac-b58e-4c1d-89ea-b2dbfc7358fc",
        ),
        (
            ".staging.azuredatabricks.net",
            "4a67d088-db5c-48f1-9ff2-0aace800ae68",
        ),
        (
            ".azuredatabricks.net",
            "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d",
        ),
        (
            ".databricks.azure.us",
            "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d",
        ),
        (
            ".databricks.azure.cn",
            "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d",
        ),
    ] {
        if host.ends_with(zone) {
            return tenant;
        }
    }
    ""
}

#[derive(Debug, Clone)]
struct Tok {
    access: String,
    ttype: String,
    refresh: String,
    /// Unix seconds; None = no expiry.
    expiry: Option<i64>,
}

impl Tok {
    fn header(&self) -> String {
        let t = if self.ttype.eq_ignore_ascii_case("bearer") || self.ttype.is_empty() {
            "Bearer".to_string()
        } else if self.ttype.eq_ignore_ascii_case("mac") {
            "MAC".to_string()
        } else if self.ttype.eq_ignore_ascii_case("basic") {
            "Basic".to_string()
        } else {
            self.ttype.clone()
        };
        format!("{t} {}", self.access)
    }
}

/// The U2M authenticator of one connector.
#[derive(Debug)]
pub struct U2m {
    client_id: String,
    auth_url: String,
    token_url: String,
    redirect_url: String,
    scopes: Vec<String>,
    /// The token source after the first sign-in.
    token: Option<Tok>,
    style: Option<bool>,
}

/// `u2m.NewAuthenticator(host, 0)`.
pub fn new_authenticator(env: &dyn Env, host: &str) -> Result<U2m> {
    let cloud = crate::sqlgo::infer_cloud(host);
    let client_id = match cloud {
        "AWS" | "GCP" => CLIENT_ID,
        "Azure" => AZURE_CLIENT_ID,
        _ => return Err(go("unhandled cloud type: Unknown")),
    };
    let mut scopes = vec!["offline_access".to_string()];
    if cloud == "Azure" {
        scopes.push(format!("{}/user_impersonation", azure_tenant(host)));
    } else {
        scopes.push("sql".into());
    }
    let (auth_url, token_url) = crate::sqlgo::get_endpoint(env, host).map_err(|e| {
        go(format!(
            "unable to generate oauth2.Config: could not lookup provider details: {e}"
        ))
    })?;
    Ok(U2m {
        client_id: client_id.to_string(),
        auth_url,
        token_url,
        redirect_url: format!("http://{REDIRECT}"),
        scopes,
        token: None,
        style: None,
    })
}

/// `base64.RawURLEncoding`.
fn base64_raw_url(b: &[u8]) -> String {
    base64_std(b)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// `url.Values.Encode` (keys sorted).
fn encode_values(mut v: Vec<(String, String)>) -> String {
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v.iter()
        .map(|(k, x)| format!("{}={}", neturl::query_escape(k), neturl::query_escape(x)))
        .collect::<Vec<_>>()
        .join("&")
}

impl U2m {
    /// `u2mAuthenticator.Authenticate`: the `Authorization` value.
    pub fn authenticate(&mut self, env: &dyn Env) -> Result<String> {
        if self.token.is_some() {
            return match self.valid_or_refresh(env) {
                Ok(t) => Ok(t.header()),
                // token.SetAuthHeader(r) on the nil token of a failed refresh.
                Err(e) if e.to_string().contains("invalid_grant") => {
                    Err(Error::Unsupported(godiag::crash::nil_dereference()))
                }
                Err(e) => Err(e),
            };
        }
        let t = self
            .sign_in(env)
            .map_err(|e| go(format!("unable to get token source: {e}")))?;
        self.token = Some(t.clone());
        Ok(t.header())
    }

    /// `oauth2.ReuseTokenSource` with the config's refreshing source.
    fn valid_or_refresh(&mut self, env: &dyn Env) -> Result<Tok> {
        let Some(t) = self.token.clone() else {
            return Err(go("oauth2: token expired and refresh token is not set"));
        };
        let valid = !t.access.is_empty() && t.expiry.is_none_or(|e| e - 10 >= env.now_unix());
        if valid {
            return Ok(t);
        }
        if t.refresh.is_empty() {
            return Err(go("oauth2: token expired and refresh token is not set"));
        }
        let mut n = self.token_request(
            env,
            vec![
                ("grant_type".into(), "refresh_token".into()),
                ("refresh_token".into(), t.refresh.clone()),
            ],
        )?;
        if n.refresh.is_empty() {
            n.refresh = t.refresh;
        }
        self.token = Some(n.clone());
        Ok(n)
    }

    /// `internal.RetrieveToken` with `AuthStyleAutoDetect` (header first, then params).
    fn token_request(&mut self, env: &dyn Env, vals: Vec<(String, String)>) -> Result<Tok> {
        let styles: Vec<bool> = match self.style {
            Some(s) => vec![s],
            None => vec![true, false],
        };
        let mut last = None;
        for header in styles {
            let mut v = vals.clone();
            if !header {
                v.push(("client_id".into(), self.client_id.clone()));
            }
            let mut req = HttpRequest::new("POST", &self.token_url, ClientKind::Default);
            req.body = Some(encode_values(v).into_bytes());
            req.set_header("Content-Type", "application/x-www-form-urlencoded");
            if header {
                let creds = format!("{}:", neturl::query_escape(&self.client_id));
                req.set_header(
                    "Authorization",
                    &format!("Basic {}", base64_std(creds.as_bytes())),
                );
            }
            let r = match env.round_trip(&req) {
                Ok(r) => crate::sqlgo::parse_token_response_full(&r),
                Err(crate::env::TransportError::Go(c)) => {
                    Err(go(crate::goutil::url_error("POST", &self.token_url, &c)))
                }
            };
            match r {
                Ok((access, ttype, expires, refresh)) => {
                    if self.style.is_none() {
                        self.style = Some(header);
                    }
                    return Ok(Tok {
                        access,
                        ttype,
                        refresh,
                        expiry: (expires > 0).then(|| env.now_unix() + expires),
                    });
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| go("oauth2: token request failed")))
    }

    /// `tokenSourceProvider.GetTokenSource`.
    fn sign_in(&mut self, env: &dyn Env) -> Result<Tok> {
        let mut sb = [0u8; 16];
        env.random_bytes(&mut sb);
        let state = base64_raw_url(&sb);
        let mut vb = [0u8; 32];
        env.random_bytes(&mut vb);
        let verifier: String = vb.iter().map(|b| format!("{b:02x}")).collect();
        let challenge = {
            use sha2::Digest;
            base64_raw_url(&sha2::Sha256::digest(verifier.as_bytes()))
        };
        // oauth2.Config.AuthCodeURL.
        let v = vec![
            ("response_type".to_string(), "code".to_string()),
            ("client_id".to_string(), self.client_id.clone()),
            ("redirect_uri".to_string(), self.redirect_url.clone()),
            ("scope".to_string(), self.scopes.join(" ")),
            ("state".to_string(), state.clone()),
            ("code_challenge".to_string(), challenge),
            ("code_challenge_method".to_string(), "S256".to_string()),
        ];
        let sep = if self.auth_url.contains('?') {
            "&"
        } else {
            "?"
        };
        let login_url = format!("{}{sep}{}", self.auth_url, encode_values(v));
        crate::zlog::log(
            crate::zlog::INFO,
            &[],
            &format!("listening on http://{REDIRECT}/"),
        );
        let listener = listen_localhost()?;
        let (tx, rx) = mpsc::channel::<(String, String, String)>();
        let st = state.clone();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let server = std::thread::spawn(move || serve(listener, &st, &tx, &stop2));
        goslog::prelude::flush();
        gostdio::print(
            gostdio::Stream::Stdout,
            format!("\nOpen URL in Browser to Continue: {login_url}\n\n").as_bytes(),
        );
        if env.open_browser(&login_url).is_err() {
            gostdio::print(
                gostdio::Stream::Stdout,
                format!(
                    "Unable to open browser automatically. Please open manually:  {login_url}\n"
                )
                .as_bytes(),
            );
        }
        let got = rx.recv_timeout(Duration::from_secs(120));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Wake the accept loop so the server thread ends (srv.Close()).
        let _ = TcpStream::connect(("127.0.0.1", 8030));
        let _ = server.join();
        let (err, details, code) = match got {
            Ok(r) => r,
            Err(_) => return Err(go("timed out waiting for response from provider")),
        };
        if !err.is_empty() {
            return Err(go(format!("identity provider error: {err}: {details}")));
        }
        self.token_request(
            env,
            vec![
                ("grant_type".into(), "authorization_code".into()),
                ("code".into(), code),
                ("redirect_uri".into(), self.redirect_url.clone()),
                ("code_verifier".into(), verifier),
            ],
        )
        .map_err(|e| go(format!("failed to exchange token: {e}")))
    }
}

/// `net.Listen("tcp", "localhost:8030")`.
fn listen_localhost() -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", 8030)).map_err(|e| {
        let t = gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string());
        go(format!("listen tcp 127.0.0.1:8030: bind: {t}"))
    })
}

/// The callback server: every request is answered as `tokenSourceProvider.ServeHTTP` does;
/// the first one ends the wait.
fn serve(
    l: TcpListener,
    state: &str,
    tx: &mpsc::Sender<(String, String, String)>,
    stop: &std::sync::atomic::AtomicBool,
) {
    let mut sent = false;
    for conn in l.incoming() {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let Ok(mut s) = conn else {
            continue;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let Some(target) = read_target(&s) else {
            continue;
        };
        let query = target.split_once('?').map(|x| x.1).unwrap_or("");
        let vals = neturl::parse_query(query)
            .map(|(v, _)| v)
            .unwrap_or_default();
        let get = |k: &str| neturl::values_get(&vals, k).to_string();
        let (err, details, st, code) = (
            get("error"),
            get("error_description"),
            get("state"),
            get("code"),
        );
        let (status, body) = if !err.is_empty() {
            crate::zlog::log(crate::zlog::ERROR, &[], &err);
            (
                400,
                crate::u2m_html::error_html(&format!("Identity Provider returned an error: {err}")),
            )
        } else if st != state && target != "/favicon.ico" {
            let msg = "Authentication state received did not match original request. Please try to login again.";
            crate::zlog::log(crate::zlog::ERROR, &[], msg);
            (400, crate::u2m_html::error_html(msg))
        } else {
            (
                200,
                crate::u2m_html::info_html(
                    "CLI Login Success",
                    "You may close this window anytime now and go back to terminal",
                ),
            )
        };
        let reason = if status == 200 { "OK" } else { "Bad Request" };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(head.as_bytes());
        let _ = s.write_all(body.as_bytes());
        let _ = s.flush();
        if !sent {
            sent = tx.send((err, details, code)).is_ok();
        }
    }
}

/// The request target of one HTTP/1.x request (headers read and dropped).
fn read_target(s: &TcpStream) -> Option<String> {
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let target = line.split(' ').nth(1)?.to_string();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 || h == "\r\n" || h == "\n" || Instant::now() > deadline {
            break;
        }
    }
    Some(target)
}

/// `github.com/pkg/browser.OpenURL`: the platform opener with tbls' stdout and stderr.
pub fn open_url(url: &str) -> std::result::Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        run_cmd("open", &[url])
    }
    #[cfg(windows)]
    {
        // pkg/browser calls ShellExecute on the URL; rundll32's FileProtocolHandler is the
        // same shell association without unsafe FFI.
        run_cmd("rundll32", &["url.dll,FileProtocolHandler", url])
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let providers = ["xdg-open", "x-www-browser", "www-browser"];
        let path_env = std::env::var("PATH").unwrap_or_default();
        for p in providers {
            if goexec::look_path(p, &path_env).1.is_none() {
                return run_cmd(p, &[url]);
            }
        }
        Err(format!(
            "exec: {}: executable file not found in $PATH",
            crate::goutil::go_quote(&providers.join(","))
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = url;
        Err("browser: unsupported platform".into())
    }
}

/// pkg/browser `runCmd`: `exec.Command(prog, args...)` with tbls' stdout and stderr, `Run()`.
#[allow(dead_code)]
fn run_cmd(prog: &str, args: &[&str]) -> std::result::Result<(), String> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    let path = match goexec::command_path(prog, &path_env) {
        Ok(p) => p,
        Err(goexec::Error::Go(t) | goexec::Error::Unsupported(t)) => return Err(t),
    };
    let mut argv = vec![prog.as_bytes().to_vec()];
    argv.extend(args.iter().map(|a| a.as_bytes().to_vec()));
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
    goslog::prelude::flush();
    match goexec::run_spec(&spec) {
        Ok(f) => match f.wait_error() {
            None => Ok(()),
            Some(e) => Err(e),
        },
        Err(goexec::StartError::Go(t) | goexec::StartError::Unsupported(t)) => Err(t),
        Err(goexec::StartError::Errno(n)) => Err(format!(
            "fork/exec {path}: {}",
            gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"))
        )),
    }
}
