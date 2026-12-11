//! The outside world of the driver: HTTP round trips, the clock, sleeping, randomness and
//! environment variables. [`SystemEnv`] is the real one; tests inject a recording one that
//! talks plain HTTP to a local mock server and skips retry waits.

use std::time::Duration;

use schema_rs::Error;

/// An HTTP request as Go's `net/http` client receives it from the caller (the transport
/// adds `Host`, `Content-Length`, `Accept-Encoding: gzip` and the default `User-Agent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    /// Header fields with Go-canonical keys, in the order they were set (Go sorts them on
    /// the wire; the order here carries no meaning).
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// The body's length is unknown to Go's transport (a wrapping reader), so it is sent
    /// with `Transfer-Encoding: chunked` instead of `Content-Length`.
    pub chunked: bool,
    /// Which Go client sends it (selects timeouts/transport options in the real transport).
    pub client: ClientKind,
    /// The SDK's `skip_verify` (`tls.Config{InsecureSkipVerify: true}` on its transport).
    pub insecure_skip_verify: bool,
}

/// The Go `http.Client`s the Go program uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    /// databricks-sql-go's pooled client (900 s timeout, Thrift, feature flags).
    SqlDriver,
    /// databricks-sql-go OAuth discovery client (`&http.Client{Timeout: 10s}`).
    SqlOAuthDiscovery,
    /// `http.DefaultClient` (oauth2 token requests of databricks-sql-go, CloudFetch).
    Default,
    /// databricks-sdk-go `httpclient.ApiClient` (`defaultTransport`, 60 s request timeout).
    Sdk,
    /// databricks-sdk-go's `azureTenantIdFetchClient` (`http.DefaultTransport`, redirects
    /// not followed: `CheckRedirect` returns `http.ErrUseLastResponse`).
    SdkNoRedirect,
}

impl HttpRequest {
    pub fn new(method: &str, url: &str, client: ClientKind) -> Self {
        HttpRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers: Vec::new(),
            body: None,
            chunked: false,
            client,
            insecure_skip_verify: false,
        }
    }

    /// Go `Header.Set` (key canonicalized, replaces earlier values).
    pub fn set_header(&mut self, k: &str, v: &str) {
        let k = canonical_header_key(k);
        self.headers.retain(|(hk, _)| *hk != k);
        self.headers.push((k, v.to_string()));
    }

    /// Go `Header.Add`.
    pub fn add_header(&mut self, k: &str, v: &str) {
        self.headers.push((canonical_header_key(k), v.to_string()));
    }

    /// Go `Header.Get`.
    pub fn header(&self, k: &str) -> &str {
        let k = canonical_header_key(k);
        self.headers
            .iter()
            .find(|(hk, _)| *hk == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }
}

/// A response with its whole body read (and gunzipped when the transport asked for gzip).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    /// Go `resp.Status`, e.g. `"401 Unauthorized"`.
    pub status: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Go `Header.Get`.
    pub fn header(&self, k: &str) -> &str {
        let k = canonical_header_key(k);
        self.headers
            .iter()
            .find(|(hk, _)| canonical_header_key(hk) == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    /// Whether the header is present (Go `resp.Header[k]` ok).
    pub fn has_header(&self, k: &str) -> bool {
        let k = canonical_header_key(k);
        self.headers
            .iter()
            .any(|(hk, _)| canonical_header_key(hk) == k)
    }
}

/// A failed round trip: `Go(cause)` is the text of the error inside Go's `*url.Error`
/// (what follows `Post "<url>": `), e.g. `dial tcp: lookup x: no such host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Go(String),
}

impl From<TransportError> for Error {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Go(m) => Error::Go(m),
        }
    }
}

/// Everything the driver needs from the outside.
pub trait Env: Send + Sync {
    /// One `http.Client.Do` of the request's [`ClientKind`]: redirects are followed as Go's
    /// default `CheckRedirect` does (except for [`ClientKind::SdkNoRedirect`]); no retries.
    fn round_trip(&self, req: &HttpRequest) -> std::result::Result<HttpResponse, TransportError>;
    /// `github.com/pkg/browser.OpenURL` (U2M sign-in): the platform opener. Tests record the
    /// URL instead.
    fn open_browser(&self, url: &str) -> std::result::Result<(), String> {
        crate::u2m::open_url(url)
    }
    /// Whether this is the real process environment ([`SystemEnv`]): libraries with their
    /// own HTTP clients (gcpauth) then use `crates/gohttp` directly.
    fn is_system(&self) -> bool {
        false
    }
    /// `time.Sleep` / a retry backoff timer.
    fn sleep(&self, d: Duration);
    /// `os.Getenv` (None when unset).
    fn getenv(&self, key: &str) -> Option<String>;
    /// `time.Now().Unix()`.
    fn now_unix(&self) -> i64;
    /// `time.Now()` in nanoseconds since the Unix epoch (token expiries, retry deadlines,
    /// rate limits). Tests use a virtual clock that advances with [`Env::sleep`].
    fn now_nanos(&self) -> i128 {
        i128::from(self.now_unix()) * 1_000_000_000
    }
    /// `os.ReadFile` (config files, OIDC token files).
    fn read_file(&self, path: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }
    /// `os.Stat`: `Ok((is_regular, size, mode bits))`.
    fn stat(&self, path: &str) -> std::io::Result<(bool, u64, u32)> {
        let m = std::fs::metadata(path)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = 0;
        Ok((m.is_file(), m.len(), mode))
    }
    /// Random bytes (Go `crypto/rand` / `math/rand`).
    fn random_bytes(&self, buf: &mut [u8]);
    /// Whether a file exists (SDK config file lookup).
    fn file_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }
    /// Go's standard logger (`log.Printf`, which databricks-sdk-go's default `SimpleLogger`
    /// writes its Info and Warn lines with): `2006/01/02 15:04:05 <msg>` on stderr.
    /// `exec.Command(name, args...).Output()` (the Databricks and Azure CLIs of the default
    /// credential chain, ADR-020). `Err` is an internal failure text.
    fn command_output(
        &self,
        name: &str,
        args: &[String],
    ) -> std::result::Result<CmdResult, String> {
        system_command_output(name, args)
    }
    fn log(&self, msg: &str) {
        goslog::prelude::flush();
        // log.Printf adds a newline only when the message does not end with one.
        let nl = if msg.ends_with('\n') { "" } else { "\n" };
        let line = format!("{} {msg}{nl}", crate::goutil::log_stamp(self.now_unix()));
        gostdio::print(gostdio::Stream::Stderr, line.as_bytes());
    }
}

/// What `exec.Command(name, args...).Output()` returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdResult {
    /// Exit status 0: stdout.
    Ok(Vec<u8>),
    /// An `*exec.ExitError`: the captured stderr and the error text (`exit status 1`).
    Exit { stderr: Vec<u8>, text: String },
    /// Any other error (lookup, start): Go's text.
    Start(String),
}

/// `exec.Command(name, args...).Output()` as Go runs it: `exec.LookPath` for a bare name,
/// stdin `/dev/null`, stdout and stderr captured, the environment inherited, no timeout.
pub fn system_command_output(
    name: &str,
    args: &[String],
) -> std::result::Result<CmdResult, String> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    let path = match goexec::command_path(name, &path_env) {
        Ok(p) => p,
        Err(goexec::Error::Go(t)) => return Ok(CmdResult::Start(t)),
        Err(goexec::Error::Unsupported(u)) => return Ok(CmdResult::Start(u)),
    };
    let mut argv = vec![name.as_bytes().to_vec()];
    argv.extend(args.iter().map(|a| a.as_bytes().to_vec()));
    let env = goexec::go_environ(&goexec::startup_environ(), &[]);
    let spec = goexec::Spec {
        path: path.as_bytes(),
        argv: &argv,
        env: &env,
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Capture,
        timeout: None,
    };
    match goexec::run_spec(&spec) {
        Ok(f) => match f.wait_error() {
            None => Ok(CmdResult::Ok(f.stdout)),
            Some(text) => Ok(CmdResult::Exit {
                stderr: f.stderr,
                text,
            }),
        },
        Err(goexec::StartError::Go(t)) => Ok(CmdResult::Start(t)),
        Err(goexec::StartError::Errno(n)) => {
            let t = gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"));
            Ok(CmdResult::Start(format!("fork/exec {path}: {t}")))
        }
        Err(goexec::StartError::Unsupported(u)) => Ok(CmdResult::Start(u)),
    }
}

/// Go `textproto.CanonicalMIMEHeaderKey` for ASCII keys.
pub fn canonical_header_key(k: &str) -> String {
    if !k
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return k.to_string();
    }
    let mut out = String::with_capacity(k.len());
    let mut upper = true;
    for c in k.chars() {
        if upper {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
        upper = c == '-';
    }
    out
}

/// The real environment: the process environment, the system clock, OS randomness and
/// the network through `crates/gohttp` (pure-Rust TLS).
#[derive(Debug, Default)]
pub struct SystemEnv;

impl Env for SystemEnv {
    fn is_system(&self) -> bool {
        true
    }

    fn round_trip(&self, req: &HttpRequest) -> std::result::Result<HttpResponse, TransportError> {
        crate::transport::gohttp_round_trip(req)
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }

    fn getenv(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn now_unix(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn now_nanos(&self) -> i128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
            .unwrap_or(0)
    }

    fn random_bytes(&self, buf: &mut [u8]) {
        // getrandom only fails when the OS has no random source at all; then fall back to
        // the clock (the values are trace ids and retry jitter, not secrets).
        if getrandom::getrandom(buf).is_err() {
            let mut x = u64::try_from(self.now_unix()).unwrap_or(1) | 1;
            for b in buf.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x.to_le_bytes()[0];
            }
        }
    }
}
