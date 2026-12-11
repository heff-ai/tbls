//! The pieces of gosnowflake's browser sign-in that talk to the operating system and the
//! user's browser (ADR-020 item 1):
//!
//! - [`open_browser`]: gosnowflake `openBrowser` (`url.ParseRequestURI`, http/https only) on
//!   `github.com/pkg/browser` `OpenURL`: Linux runs the first of `xdg-open`,
//!   `x-www-browser`, `www-browser` that `exec.LookPath` finds, macOS `open`, each with the
//!   URL as its only argument (no shell), stdin `/dev/null`, stdout and stderr tbls' own, and
//!   waits for it; Windows calls `ShellExecuteW(0, NULL, url, NULL, NULL, SW_SHOWNORMAL)`.
//!   pkg/browser reads no `BROWSER` variable (xdg-open itself may). A failure is returned as
//!   Go returns it (gosnowflake does not print the URL; it logs `failed to open a browser`).
//! - [`create_local_tcp_listener`]: `createLocalTCPListener` (`0.0.0.0:<port>` opened and
//!   closed, then `localhost:<port>`, i.e. 127.0.0.1).
//! - [`receive_external_browser_callback`]: the `net/http` server of
//!   `receiveExternalBrowserCallback` (Origin / CORS checks against the account URL, GET
//!   `/?token=` and POST JSON or form callbacks, `Connection: close` responses, 10 s read and
//!   write timeouts per connection, the first token wins).
//! - [`oauth_socket`]: `handleOAuthSocket` (one connection, read until a short read, a raw
//!   `HTTP/1.1 200 OK` response written after the token exchange).
//!
//! Nothing here logs or prints the tokens; the listener only binds the loopback interface.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::errors::{Error, Result, go};
use crate::log::Logger;

/// `url.ParseRequestURI(raw)`: the scheme, or Go's `*url.Error` text.
pub fn parse_request_uri(raw: &str) -> std::result::Result<String, String> {
    let quoted = || gojsonc::quote::quote(raw).unwrap_or_else(|| format!("{raw:?}"));
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err(format!(
            "parse {}: net/url: invalid control character in URL",
            quoted()
        ));
    }
    if raw.is_empty() {
        return Err("parse \"\": empty url".to_string());
    }
    if raw == "*" {
        return Ok(String::new());
    }
    // getScheme
    let mut scheme = String::new();
    for (i, c) in raw.char_indices() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || c == '+' || c == '-' || c == '.' {
            if i == 0 {
                break;
            }
            continue;
        }
        if c == ':' {
            if i == 0 {
                return Err(format!("parse {}: missing protocol scheme", quoted()));
            }
            scheme = raw[..i].to_ascii_lowercase();
        }
        break;
    }
    let rest = if scheme.is_empty() {
        raw
    } else {
        &raw[scheme.len() + 1..]
    };
    let rest = rest.split_once('?').map_or(rest, |(a, _)| a);
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            return Ok(scheme);
        }
        return Err(format!("parse {}: invalid URI for request", quoted()));
    }
    if scheme.is_empty() {
        // A path-only request URI: only its escapes can fail.
        return gohttp::url::unescape(rest, gohttp::url::Mode::Path)
            .map(|_| String::new())
            .map_err(|e| format!("parse {}: {}", quoted(), err_text(e)));
    }
    // Scheme and "//authority/path": url.Parse of the same text, with `#` (part of the path
    // or query here, not a fragment) escaped so that it is not split off.
    match gohttp::url::parse(&raw.replace('#', "%23")) {
        Ok(_) => Ok(scheme),
        Err(e) => {
            let t = err_text(e);
            let prefix = format!(
                "parse {}: ",
                gojsonc::quote::quote(&raw.replace('#', "%23")).unwrap_or_default()
            );
            let msg = t.strip_prefix(&prefix).unwrap_or(&t).to_string();
            Err(format!("parse {}: {msg}", quoted()))
        }
    }
}

fn err_text(e: gohttp::Error) -> String {
    match e {
        gohttp::Error::Go(m) => m,
        gohttp::Error::Unsupported(m) => m,
    }
}

/// gosnowflake `openBrowser` (`authexternalbrowser.go`): the error Go returns.
pub fn open_browser(url: &str, logger: &Logger) -> Result<()> {
    if let Err(e) = parse_request_uri(url) {
        logger.error(
            "authexternalbrowser.go:89",
            &format!("error parsing url {url}, err: {e}"),
            None,
        );
        return Err(go(e));
    }
    let scheme = parse_request_uri(url).unwrap_or_default();
    if scheme != "http" && scheme != "https" {
        return Err(go(format!("invalid browser URL: {url}")));
    }
    match os_open_url(url) {
        Ok(()) => Ok(()),
        Err(Error::Go(e)) => {
            logger.error(
                "authexternalbrowser.go:97",
                &format!("failed to open a browser. err: {e}"),
                None,
            );
            Err(go(e))
        }
        Err(u) => Err(u),
    }
}

/// pkg/browser `runCmd(prog, url)`: `exec.Command(prog, url)` with stdout and stderr set to
/// tbls' own, then `Run()`.
#[cfg(unix)]
fn run_cmd(prog: &str, url: &str) -> Result<()> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    let path = match goexec::command_path(prog, &path_env) {
        Ok(p) => p,
        Err(goexec::Error::Go(t)) => return Err(go(t)),
        Err(goexec::Error::Unsupported(u)) => return Err(crate::errors::unsupported(u)),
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
    goslog::prelude::flush();
    match goexec::run_spec(&spec) {
        Ok(f) => match f.wait_error() {
            None => Ok(()),
            Some(e) => Err(go(e)),
        },
        Err(goexec::StartError::Go(t)) => Err(go(t)),
        Err(goexec::StartError::Errno(n)) => {
            // syscall.Errno.Error() of a number without a table entry: "errno N".
            let t = gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"));
            Err(go(format!("fork/exec {path}: {t}")))
        }
        Err(goexec::StartError::Unsupported(u)) => Err(crate::errors::unsupported(u)),
    }
}

/// pkg/browser `openBrowser` on Linux (`browser_linux.go`).
#[cfg(all(unix, not(target_os = "macos")))]
fn os_open_url(url: &str) -> Result<()> {
    let providers = ["xdg-open", "x-www-browser", "www-browser"];
    let path_env = std::env::var("PATH").unwrap_or_default();
    for p in providers {
        // `exec.LookPath(provider)` must succeed outright (a match in a relative PATH entry
        // is an ErrDot error and skipped).
        if goexec::look_path(p, &path_env).1.is_none() {
            return run_cmd(p, url);
        }
    }
    Err(go(format!(
        "exec: \"{}\": executable file not found in $PATH",
        providers.join(",")
    )))
}

/// pkg/browser `openBrowser` on macOS (`browser_darwin.go`).
#[cfg(target_os = "macos")]
fn os_open_url(url: &str) -> Result<()> {
    run_cmd("open", url)
}

/// pkg/browser `openBrowser` on Windows (`browser_windows.go`): `windows.ShellExecute`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn os_open_url(url: &str) -> Result<()> {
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
    // errnoErr(GetLastError()) of the Syscall6.
    let e = std::io::Error::last_os_error();
    match gosys::errno::io_errno_text(&e) {
        Some(t) => Err(go(t)),
        None => Err(go(format!(
            "winapi error #{}",
            e.raw_os_error().unwrap_or(0)
        ))),
    }
}

#[cfg(not(any(unix, windows)))]
fn os_open_url(_url: &str) -> Result<()> {
    Err(go(format!(
        "openBrowser: unsupported operating system: {}",
        std::env::consts::OS
    )))
}

fn listen_error(addr: &str, e: &std::io::Error) -> Error {
    match gosys::errno::io_errno_text(e) {
        Some(t) => go(format!("listen tcp {addr}: bind: {t}")),
        // Errors without an errno (none are known for bind) keep the OS text.
        None => go(format!("listen tcp {addr}: bind: {e}")),
    }
}

/// `createLocalTCPListener(port)`.
pub fn create_local_tcp_listener(port: i64, logger: &Logger) -> Result<TcpListener> {
    logger.debug(
        "authexternalbrowser.go:57",
        &format!("creating local TCP listener on port {port}"),
        None,
    );
    if !(0..=65535).contains(&port) {
        let e = format!("listen tcp: address {port}: invalid port");
        logger.warn(
            "authexternalbrowser.go:60",
            &format!("error while setting up 0.0.0.0 listener: {e}"),
            None,
        );
        return Err(go(e));
    }
    let all = format!("0.0.0.0:{port}");
    let l = TcpListener::bind(&all).map_err(|e| {
        let e = listen_error(&all, &e);
        if let Error::Go(m) = &e {
            logger.warn(
                "authexternalbrowser.go:60",
                &format!("error while setting up 0.0.0.0 listener: {m}"),
                None,
            );
        }
        e
    })?;
    logger.debug(
        "authexternalbrowser.go:63",
        "Closing 0.0.0.0 tcp listener",
        None,
    );
    drop(l);
    let local = format!("127.0.0.1:{port}");
    TcpListener::bind(&local).map_err(|e| {
        let e = listen_error(&local, &e);
        if let Error::Go(m) = &e {
            logger.warn(
                "authexternalbrowser.go:71",
                &format!("error while setting up listener: {m}"),
                None,
            );
        }
        e
    })
}

/// Runs `f` on its own thread and waits until `deadline` (Go's goroutine + `select` on a
/// timer: the work goes on in the background when the deadline passes first).
pub fn with_deadline<T: Send + 'static>(
    deadline: Instant,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

// ---------------------------------------------------------------------------------------
// HTTP/1.1 requests as Go's net/http server and http.ReadRequest read them.

/// A parsed request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub request_uri: String,
    /// Canonical header keys, values in order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// `Header.Values(key)` (key already canonical).
    pub fn values(&self, key: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    /// `Header.Get(key)`.
    pub fn get(&self, key: &str) -> &str {
        self.values(key).first().copied().unwrap_or("")
    }
}

/// textproto `CanonicalMIMEHeaderKey` (keys with invalid bytes are kept as they are).
pub fn canonical_key(k: &str) -> String {
    let valid = k
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c));
    if !valid {
        return k.to_string();
    }
    let mut upper = true;
    k.chars()
        .map(|c| {
            let o = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = c == '-';
            o
        })
        .collect()
}

fn valid_method(m: &str) -> bool {
    !m.is_empty()
        && m.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// `http.ParseHTTPVersion` accepts `HTTP/1.0`, `HTTP/1.1` and `HTTP/<d>.<d>` forms.
fn valid_version(v: &str) -> bool {
    match v {
        "HTTP/1.1" | "HTTP/1.0" => true,
        _ => {
            let Some(r) = v.strip_prefix("HTTP/") else {
                return false;
            };
            let b = r.as_bytes();
            b.len() == 3 && b[0].is_ascii_digit() && b[1] == b'.' && b[2].is_ascii_digit()
        }
    }
}

/// Parses the head (request line and headers, without the final blank line) as
/// `http.ReadRequest` does; `Err` is Go's error text.
pub fn parse_head(head: &str) -> std::result::Result<Request, String> {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let quote = |s: &str| gojsonc::quote::quote(s).unwrap_or_else(|| format!("{s:?}"));
    let Some((method, rest)) = first.split_once(' ') else {
        return Err(format!("malformed HTTP request {}", quote(first)));
    };
    let Some((uri, proto)) = rest.split_once(' ') else {
        return Err(format!("malformed HTTP request {}", quote(first)));
    };
    if !valid_version(proto) {
        return Err(format!("malformed HTTP version {}", quote(proto)));
    }
    if !valid_method(method) {
        return Err(format!("invalid method {}", quote(method)));
    }
    if uri != "*" {
        parse_request_uri(uri)?;
    }
    let mut headers = Vec::new();
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            return Err(format!(
                "malformed MIME header: missing colon: {}",
                quote(l)
            ));
        };
        if k.is_empty() || k.ends_with([' ', '\t']) {
            return Err(format!("malformed MIME header line: {l}"));
        }
        headers.push((
            canonical_key(k),
            v.trim_matches(|c| c == ' ' || c == '\t').to_string(),
        ));
    }
    Ok(Request {
        method: method.to_string(),
        request_uri: uri.to_string(),
        headers,
        body: Vec::new(),
    })
}

/// `Request.URL` path and raw query of a request URI (origin form or absolute form).
fn url_path_query(uri: &str) -> (String, String) {
    match gohttp::url::parse(&uri.replace('#', "%23")) {
        Ok(u) => (u.path.clone(), u.raw_query.clone()),
        Err(_) => (String::new(), String::new()),
    }
}

/// Reads one request (head and body) from a connection: `None` when the connection fails or
/// the request cannot be read (Go answers `400 Bad Request` then).
fn read_request(s: &mut TcpStream) -> std::result::Result<Request, ()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = i;
            break;
        }
        if buf.len() > (1 << 20) + 4096 {
            return Err(());
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ())?;
    let mut req = parse_head(head).map_err(|_| ())?;
    let mut rest = buf[head_end + 4..].to_vec();
    let te = req.get("Transfer-Encoding").to_ascii_lowercase();
    if te == "chunked" {
        let mut body = Vec::new();
        loop {
            let line_end = loop {
                if let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
                    break i;
                }
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => return Err(()),
                    Ok(n) => rest.extend_from_slice(&chunk[..n]),
                }
            };
            let line = std::str::from_utf8(&rest[..line_end]).map_err(|_| ())?;
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| ())?;
            rest.drain(..line_end + 2);
            while rest.len() < size + 2 {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => return Err(()),
                    Ok(n) => rest.extend_from_slice(&chunk[..n]),
                }
            }
            if size == 0 {
                break;
            }
            body.extend_from_slice(&rest[..size]);
            rest.drain(..size + 2);
        }
        req.body = body;
    } else if !req.get("Content-Length").is_empty() {
        let n: usize = req.get("Content-Length").trim().parse().map_err(|_| ())?;
        while rest.len() < n {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return Err(()),
                Ok(k) => rest.extend_from_slice(&chunk[..k]),
            }
        }
        rest.truncate(n);
        req.body = rest;
    }
    Ok(req)
}

/// Go's `http.TimeFormat` of now (the `Date` header).
fn http_date() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (y, m, d) = civil(days);
    const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MO: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {d:02} {} {y} {:02}:{:02}:{:02} GMT",
        WD[days.rem_euclid(7) as usize],
        MO[(m - 1) as usize],
        tod / 3600,
        tod / 60 % 60,
        tod % 60
    )
}

fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        _ => "",
    }
}

/// `writeExternalBrowserResponse`: the handler's headers plus `Connection: close`,
/// `Content-Length` and (for a body) `Content-Type`, written sorted as net/http does, then
/// the server's `Date`.
fn write_response(s: &mut TcpStream, code: u16, mut headers: Vec<(String, String)>, body: &str) {
    headers.retain(|(k, _)| k != "Connection" && k != "Content-Length" && k != "Content-Type");
    headers.push(("Connection".into(), "close".into()));
    headers.push(("Content-Length".into(), body.len().to_string()));
    if !body.is_empty() {
        headers.push(("Content-Type".into(), "text/html; charset=utf-8".into()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = format!("HTTP/1.1 {code} {}\r\n", status_text(code));
    for (k, v) in &headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Date: {}\r\n\r\n", http_date()));
    out.push_str(body);
    let _ = s.write_all(out.as_bytes());
    let _ = s.flush();
}

/// The account URL (`sr.getURL()`): scheme, hostname and effective port.
#[derive(Debug, Clone)]
pub struct AccountUrl {
    pub scheme: String,
    pub host: String,
    pub port: String,
}

fn effective_port(scheme: &str, port: &str) -> String {
    if !port.is_empty() {
        return port.to_string();
    }
    match scheme.to_ascii_lowercase().as_str() {
        "http" => "80".into(),
        "https" => "443".into(),
        _ => String::new(),
    }
}

/// `externalBrowserOriginMatchesAccount`.
pub fn origin_matches_account(origin: &str, account: &AccountUrl) -> bool {
    let Ok(o) = gohttp::url::parse(origin) else {
        return false;
    };
    if o.user.is_some()
        || !(o.path.is_empty() || o.path == "/")
        || !o.raw_query.is_empty()
        || !o.fragment.is_empty()
    {
        return false;
    }
    o.scheme.eq_ignore_ascii_case(&account.scheme)
        && o.hostname().eq_ignore_ascii_case(&account.host)
        && effective_port(&o.scheme, o.port()) == effective_port(&account.scheme, &account.port)
}

/// `validExternalBrowserPreflight`.
fn valid_preflight(r: &Request, account: &AccountUrl) -> bool {
    let origins = r.values("Origin");
    if origins.len() != 1 || !origin_matches_account(origins[0], account) {
        return false;
    }
    let m = r.values("Access-Control-Request-Method");
    if m.len() != 1 || !m[0].eq_ignore_ascii_case("POST") {
        return false;
    }
    r.values("Access-Control-Request-Headers").iter().all(|v| {
        v.split(',')
            .all(|h| h.trim().eq_ignore_ascii_case("Content-Type"))
    })
}

/// `tokenFromJSONCallbackBody`: the `token` member of a JSON object (`encoding/json` matches
/// the field name case-insensitively; any decoding error gives "").
fn token_from_json(body: &[u8]) -> String {
    if gojsonc::check_valid(body).is_err() {
        return String::new();
    }
    let node = gojsonc::parse_valid(body);
    // null decodes to nothing; any other non-object is a type error: "" either way.
    let gojsonc::Kind::Object(members) = node.kind else {
        return String::new();
    };
    let mut tok = String::new();
    for (k, v) in members {
        if !k.eq_ignore_ascii_case("token") {
            continue;
        }
        match v.kind {
            gojsonc::Kind::String(s) => tok = s,
            gojsonc::Kind::Null => {}
            _ => return String::new(),
        }
    }
    tok
}

/// `tokenFromFormCallbackBody`.
fn token_from_form(body: &str) -> String {
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "token"
        {
            return gohttp::url::query_unescape(v).unwrap_or_default();
        }
    }
    String::new()
}

/// `getTokenFromResponse` of the request line Go rebuilds.
fn token_from_request_line(uri: &str) -> Option<String> {
    let line = format!("GET {uri} HTTP/1.1");
    let rest = line.strip_prefix("GET /?token=")?;
    Some(rest.split(' ').next().unwrap_or("").to_string())
}

/// One request of the callback server; `Some(token)` when it carried a token.
fn handle_callback(
    s: &mut TcpStream,
    r: &Request,
    account: &AccountUrl,
    application: &str,
    logger: &Logger,
) -> Option<String> {
    let mut respond = |code: u16, h: Vec<(String, String)>, body: &str| {
        write_response(s, code, h, body);
    };
    if r.method == "OPTIONS" {
        let mut h = Vec::new();
        let mut code = 403;
        if valid_preflight(r, account) {
            h.push((
                "Access-Control-Allow-Origin".to_string(),
                r.get("Origin").to_string(),
            ));
            h.push((
                "Access-Control-Allow-Methods".into(),
                "POST, GET, OPTIONS".into(),
            ));
            h.push(("Access-Control-Allow-Headers".into(), "Content-Type".into()));
            code = 200;
        }
        respond(code, h, "");
        return None;
    }
    let origins = r.values("Origin");
    let present = !origins.is_empty();
    let origin = if origins.len() == 1 { origins[0] } else { "" };
    let is_null = origin.trim().eq_ignore_ascii_case("null");
    let matches = origins.len() == 1 && !is_null && origin_matches_account(origin, account);
    let reject = if r.method == "POST" {
        !matches
    } else {
        present && !is_null && !matches
    };
    if reject {
        respond(403, Vec::new(), "");
        return None;
    }
    let token = match r.method.as_str() {
        "POST" => {
            let t = token_from_json(&r.body);
            if t.is_empty() {
                token_from_form(&String::from_utf8_lossy(&r.body))
            } else {
                t
            }
        }
        "GET" => {
            let (path, q) = url_path_query(&r.request_uri);
            if path != "/" || !q.starts_with("token=") {
                respond(400, Vec::new(), "");
                return None;
            }
            match token_from_request_line(&r.request_uri) {
                Some(t) => t,
                None => {
                    // getTokenFromResponse: an absolute-form request URI.
                    logger.error(
                        "authexternalbrowser.go:196",
                        "response is malformed. ",
                        None,
                    );
                    String::new()
                }
            }
        }
        _ => {
            respond(405, Vec::new(), "");
            return None;
        }
    };
    if token.is_empty() {
        respond(400, Vec::new(), "");
        return None;
    }
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"/>\n<title>SAML Response for Snowflake</title></head>\n<body>\nYour identity was confirmed and propagated to Snowflake {application}.\nYou can close this window now and go back where you started from.\n</body></html>"
    );
    let mut h = Vec::new();
    if !origin.is_empty() && !is_null {
        h.push((
            "Access-Control-Allow-Origin".to_string(),
            origin.to_string(),
        ));
        h.push(("Vary".to_string(), "Origin".to_string()));
    }
    respond(200, h, &body);
    Some(token)
}

/// How a callback wait ended.
pub enum Callback {
    Token(String),
    /// The deadline passed (`ctx.Err()`).
    TimedOut,
}

/// `receiveExternalBrowserCallback` on `listener` until `deadline`.
pub fn receive_external_browser_callback(
    listener: TcpListener,
    account: &AccountUrl,
    application: &str,
    deadline: Instant,
    logger: &Logger,
) -> Result<Callback> {
    listener
        .set_nonblocking(true)
        // A bound TCP listener can always be made non-blocking.
        .map_err(|e| crate::errors::internal(format!("listener: {e}")))?;
    let (tx, rx) = mpsc::channel::<String>();
    let mut conns: Vec<TcpStream> = Vec::new();
    let mut temp_delay = Duration::ZERO;
    let result = loop {
        if let Ok(t) = rx.try_recv() {
            break Callback::Token(t);
        }
        if Instant::now() >= deadline {
            break Callback::TimedOut;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                if let Ok(c) = stream.try_clone() {
                    conns.push(c);
                }
                let tx = tx.clone();
                let account = account.clone();
                let application = application.to_string();
                let logger = logger.clone();
                std::thread::spawn(move || {
                    let mut s = stream;
                    match read_request(&mut s) {
                        Ok(r) => {
                            if let Some(t) =
                                handle_callback(&mut s, &r, &account, &application, &logger)
                            {
                                let _ = tx.send(t);
                            }
                        }
                        Err(()) => {
                            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request");
                        }
                    }
                    let _ = s.shutdown(std::net::Shutdown::Both);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                temp_delay = Duration::ZERO;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => match accept_failure(&e) {
                // The poller retries these itself (EINTR, ECONNABORTED).
                AcceptFailure::Retry => {}
                // net/http's Serve: a temporary error is logged on the standard logger and
                // retried after 5ms, doubling up to 1s.
                AcceptFailure::Temporary => {
                    temp_delay = if temp_delay.is_zero() {
                        Duration::from_millis(5)
                    } else {
                        (temp_delay * 2).min(Duration::from_secs(1))
                    };
                    std_log(&format!(
                        "http: Accept error: {}; retrying in {}",
                        accept_error_text(&listener, &e),
                        crate::godur::GoDur::from_std(temp_delay)
                    ));
                    std::thread::sleep(temp_delay);
                }
                // Any other error ends Serve, whose error the callback returns.
                AcceptFailure::Permanent => {
                    let text = accept_error_text(&listener, &e);
                    drop(listener);
                    for c in conns {
                        let _ = c.shutdown(std::net::Shutdown::Both);
                    }
                    return Err(go(text));
                }
            },
        }
    };
    // server.Close(): the listener and every open connection.
    drop(listener);
    for c in conns {
        let _ = c.shutdown(std::net::Shutdown::Both);
    }
    Ok(result)
}

/// The accepted connection and what was read from it (or the read error's text).
/// How Go treats an accept error.
enum AcceptFailure {
    /// Retried inside the poller without a trace (EINTR, ECONNABORTED).
    Retry,
    /// `net.Error.Temporary()` (EMFILE, ENFILE, EAGAIN, ETIMEDOUT, ...).
    Temporary,
    Permanent,
}

fn accept_failure(e: &std::io::Error) -> AcceptFailure {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::Interrupted | ErrorKind::ConnectionAborted => return AcceptFailure::Retry,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => return AcceptFailure::Temporary,
        _ => {}
    }
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        if let Some(n) = e.raw_os_error()
            && [
                Errno::EMFILE,
                Errno::ENFILE,
                Errno::ETIMEDOUT,
                Errno::EAGAIN,
            ]
            .iter()
            .any(|x| *x as i32 == n)
        {
            return AcceptFailure::Temporary;
        }
    }
    #[cfg(windows)]
    if matches!(e.kind(), std::io::ErrorKind::ConnectionReset) {
        return AcceptFailure::Temporary;
    }
    AcceptFailure::Permanent
}

/// Go's `(*TCPListener).Accept` error text: `accept tcp <laddr>: accept4: <errno text>`.
fn accept_error_text(listener: &TcpListener, e: &std::io::Error) -> String {
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let sys = if cfg!(any(target_os = "macos", target_os = "ios")) {
        "accept"
    } else if cfg!(windows) {
        "acceptex"
    } else {
        "accept4"
    };
    let t = gosys::errno::io_errno_text(e).unwrap_or_else(|| e.to_string());
    format!("accept tcp {addr}: {sys}: {t}")
}

/// Go's standard logger (`log.Printf`, which net/http's server uses without an
/// `ErrorLog`): `2006/01/02 15:04:05 <msg>` in the local zone on stderr.
fn std_log(msg: &str) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let stamp = gohttp::gotime::format_local_rfc3339(secs)
        .ok()
        .and_then(|s| {
            s.get(..19)
                .map(|t| t.replacen('-', "/", 2).replacen('T', " ", 1))
        })
        .unwrap_or_default();
    goslog::Sink::Stderr.write(format!("{stamp} {msg}\n").as_bytes());
}

pub type SocketRead = (TcpStream, std::result::Result<Vec<u8>, String>);

/// `handleOAuthSocket`'s read: the bytes of the first connection (read until a read returns
/// fewer than 8192 bytes, or EOF), with the connection kept for the response.
pub fn oauth_socket_read(
    listener: &TcpListener,
    deadline: Instant,
    logger: &Logger,
) -> Result<Option<SocketRead>> {
    listener
        .set_nonblocking(true)
        // A bound TCP listener can always be made non-blocking.
        .map_err(|e| crate::errors::internal(format!("listener: {e}")))?;
    let mut conn = loop {
        if Instant::now() >= deadline {
            return Ok(None);
        }
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if matches!(accept_failure(&e), AcceptFailure::Retry) => {}
            // `AcceptTCP` failing: handleOAuthSocket logs it and returns; the sign-in then
            // waits for its timeout, as in Go.
            Err(e) => {
                logger.warn(
                    "auth_oauth.go:296",
                    &format!("error creating socket. {}", accept_error_text(listener, &e)),
                    None,
                );
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return Ok(None);
            }
        }
    };
    let _ = conn.set_nonblocking(false);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        let _ = conn.set_read_timeout(Some(left));
        match conn.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if n < buf.len() {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) => {
                let t = gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string());
                let local = conn.local_addr().map(|a| a.to_string()).unwrap_or_default();
                let remote = conn.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                return Ok(Some((
                    conn,
                    Err(format!("read tcp {local}->{remote}: {t}")),
                )));
            }
        }
    }
    Ok(Some((conn, Ok(out))))
}

/// `buildResponse(body)` written to the browser (`http.Response.Write`).
pub fn oauth_socket_respond(mut conn: TcpStream, body: &str) {
    let out = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let _ = conn.write_all(out.as_bytes());
    let _ = conn.flush();
}

/// `http.ReadRequest` of the bytes the OAuth socket read: the request (its URI) or Go's
/// error text.
pub fn read_request_bytes(b: &[u8]) -> std::result::Result<Request, String> {
    if b.is_empty() {
        return Err("EOF".into());
    }
    let s = String::from_utf8_lossy(b);
    let Some(end) = s.find("\r\n\r\n").or_else(|| s.find("\n\n")) else {
        // The request line alone, or headers cut short.
        if !s.contains('\n') {
            return parse_head(s.trim_end_matches('\r'))
                .and_then(|_| Err("unexpected EOF".to_string()));
        }
        return Err("unexpected EOF".into());
    };
    let head = s[..end].replace("\r\n", "\n").replace('\n', "\r\n");
    parse_head(&head)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Accept errors as Go's net/http server and `AcceptTCP` see them: retried silently,
    /// retried after a standard-logger line, or returned with Go's `OpError` text.
    #[cfg(target_os = "linux")]
    #[test]
    fn accept_errors_match_go() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let e = |n: i32| std::io::Error::from_raw_os_error(n);
        assert!(matches!(accept_failure(&e(24)), AcceptFailure::Temporary)); // EMFILE
        assert!(matches!(accept_failure(&e(23)), AcceptFailure::Temporary)); // ENFILE
        assert!(matches!(accept_failure(&e(103)), AcceptFailure::Retry)); // ECONNABORTED
        assert!(matches!(accept_failure(&e(4)), AcceptFailure::Retry)); // EINTR
        assert!(matches!(accept_failure(&e(22)), AcceptFailure::Permanent)); // EINVAL
        assert_eq!(
            accept_error_text(&l, &e(24)),
            format!("accept tcp 127.0.0.1:{port}: accept4: too many open files")
        );
        assert_eq!(
            accept_error_text(&l, &e(9)),
            format!("accept tcp 127.0.0.1:{port}: accept4: bad file descriptor")
        );
    }

    #[test]
    fn request_uri_parsing() {
        assert_eq!(parse_request_uri("https://a.b/x?y#z").unwrap(), "https");
        assert_eq!(parse_request_uri("HTTP://a").unwrap(), "http");
        assert_eq!(parse_request_uri("mailto:x").unwrap(), "mailto");
        assert_eq!(parse_request_uri("").unwrap_err(), "parse \"\": empty url");
        assert_eq!(
            parse_request_uri("foo").unwrap_err(),
            "parse \"foo\": invalid URI for request"
        );
        assert_eq!(
            parse_request_uri(":x").unwrap_err(),
            "parse \":x\": missing protocol scheme"
        );
        assert_eq!(
            parse_request_uri("http://a\n").unwrap_err(),
            "parse \"http://a\\n\": net/url: invalid control character in URL"
        );
        assert_eq!(parse_request_uri("/p?x").unwrap(), "");
    }

    #[test]
    fn origins() {
        let acct = AccountUrl {
            scheme: "https".into(),
            host: "acct.snowflakecomputing.com".into(),
            port: "443".into(),
        };
        assert!(origin_matches_account(
            "https://ACCT.snowflakecomputing.com",
            &acct
        ));
        assert!(origin_matches_account(
            "https://acct.snowflakecomputing.com:443/",
            &acct
        ));
        assert!(!origin_matches_account(
            "https://acct.snowflakecomputing.com/x",
            &acct
        ));
        assert!(!origin_matches_account(
            "http://acct.snowflakecomputing.com",
            &acct
        ));
        assert!(!origin_matches_account(
            "https://u@acct.snowflakecomputing.com",
            &acct
        ));
        assert!(!origin_matches_account("null", &acct));
    }

    #[test]
    fn callback_tokens() {
        assert_eq!(token_from_json(br#"{"TOKEN":"a"}"#), "a");
        assert_eq!(token_from_json(br#"{"token":1}"#), "");
        assert_eq!(token_from_json(b"token=x"), "");
        assert_eq!(token_from_form("a=1&token=x%20y"), "x y");
        assert_eq!(token_from_form("token=%zz"), "");
        assert_eq!(
            token_from_request_line("/?token=abc&x=1").as_deref(),
            Some("abc&x=1")
        );
        assert_eq!(token_from_request_line("http://h/?token=a"), None);
    }

    #[test]
    fn read_request_errors() {
        assert_eq!(read_request_bytes(b"").unwrap_err(), "EOF");
        assert_eq!(
            read_request_bytes(b"garbage\r\n\r\n").unwrap_err(),
            "malformed HTTP request \"garbage\""
        );
        assert_eq!(
            read_request_bytes(b"GET /?code=1 HTTP/1.1\r\nHost: x").unwrap_err(),
            "unexpected EOF"
        );
        let r = read_request_bytes(b"GET /?code=1&state=s HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(r.request_uri, "/?code=1&state=s");
        assert_eq!(
            canonical_key("access-control-request-method"),
            "Access-Control-Request-Method"
        );
    }

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_433), (2025, 12, 11));
    }
}
