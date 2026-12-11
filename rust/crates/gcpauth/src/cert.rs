//! Client certificate sources (certificate-based access, mTLS), as the two Google libraries
//! tbls' clients go through find them:
//!
//! - [`auth_default_provider`]: `cloud.google.com/go/auth/internal/transport/cert.DefaultProvider`
//!   (the transport of both clients: BigQuery's HTTP transport, Spanner's gRPC channels):
//!   the workload `certificate_config.json` (`cert_configs.workload.cert_path/key_path`),
//!   then the Enterprise Certificate Proxy, then the SecureConnect helper command
//!   (`~/.secureConnect/context_aware_metadata.json`, `cert_provider_command`), which is run
//!   once here, as Go probes it.
//! - [`api_default_source`]: `google.golang.org/api/internal/cert.DefaultSource` (BigQuery's
//!   endpoint choice and the impersonation client): the Enterprise Certificate Proxy, then
//!   SecureConnect (the command runs at the first TLS handshake that asks for a certificate).
//!
//! Both are `sync.Once` per process in Go: the result (or error) is cached in
//! [`crate::ProcessState`].
//!
//! Enterprise Certificate Proxy (`libs.ecp`: a signer program speaking net/rpc over its
//! stdin/stdout) is handled in [`crate::ecp`].

use std::sync::Arc;

use crate::gojson::{self, FieldDef, StructDef, Ty};
use crate::Ctx;

/// `errSourceUnavailable`.
pub const SOURCE_UNAVAILABLE: &str = "certificate source is unavailable";

/// A client certificate as the TLS layer gets it from the provider callback
/// (`GetClientCertificate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientCert {
    /// `tls.LoadX509KeyPair(cert_path, key_path)`, read again at every handshake that asks
    /// for a client certificate (the workload source).
    Files { cert_path: String, key_path: String },
    /// `tls.X509KeyPair(pem, pem)`: the SecureConnect helper's output (certificate and key
    /// in one PEM text), cached.
    Pem(Vec<u8>),
    /// `cert_provider_command` of a SecureConnect source that is run at the first handshake
    /// that asks for a certificate (`google.golang.org/api`'s source): the command, already
    /// validated.
    Command(Vec<String>),
    /// An Enterprise Certificate Proxy key (certificate chain from the signer, private key
    /// operations through it).
    Ecp(Arc<crate::ecp::Key>),
}

impl ClientCert {
    /// The certificate and key PEM texts, with Go's errors (`open <path>: ...` of
    /// `os.ReadFile`, the helper command's failure). None for an ECP key (no key PEM).
    pub fn key_pair_pem(&self, ctx: &Ctx) -> Option<Result<(Vec<u8>, Vec<u8>), String>> {
        match self {
            ClientCert::Files {
                cert_path,
                key_path,
            } => {
                let read = |p: &str| {
                    crate::gofs::read_file(p, None).map_err(|crate::gofs::FsError::Go(t)| t)
                };
                Some(read(cert_path).and_then(|c| read(key_path).map(|k| (c, k))))
            }
            ClientCert::Pem(p) => Some(Ok((p.clone(), p.clone()))),
            ClientCert::Command(cmd) => Some(run_helper(ctx, cmd).map(|p| (p.clone(), p))),
            ClientCert::Ecp(_) => None,
        }
    }

    /// The certificate gohttp presents (`tls.Certificate` of the callback), or the error the
    /// callback returns (Go then fails the handshake with that text). A
    /// [`ClientCert::Command`] must have been run first ([`crate::http::WithClientCert`]).
    #[cfg(feature = "gohttp")]
    pub fn tls_certificate(&self) -> Result<gohttp::tls::Certificate, String> {
        match self {
            ClientCert::Files {
                cert_path,
                key_path,
            } => gohttp::tls::load_x509_key_pair(cert_path, key_path).map_err(gohttp_text),
            ClientCert::Pem(p) => gohttp::tls::x509_key_pair(p, p).map_err(gohttp_text),
            ClientCert::Command(_) => Err(SOURCE_UNAVAILABLE.into()),
            ClientCert::Ecp(k) => k.tls_certificate(),
        }
    }
}

#[cfg(feature = "gohttp")]
fn gohttp_text(e: gohttp::Error) -> String {
    match e {
        gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
    }
}

// ---- Go structs ------------------------------------------------------------------------

const fn f(name: &'static str, ty: Ty) -> FieldDef {
    FieldDef {
        name,
        ty,
        embedded_in: None,
    }
}

static WORKLOAD_SOURCE: StructDef = StructDef {
    name: "workloadSource",
    type_string: "cert.workloadSource",
    fields: &[f("cert_path", Ty::Str), f("key_path", Ty::Str)],
};

static CERT_CONFIGS: StructDef = StructDef {
    name: "certConfigs",
    type_string: "cert.certConfigs",
    fields: &[f("workload", Ty::PtrStruct(&WORKLOAD_SOURCE))],
};

static CERTIFICATE_CONFIG: StructDef = StructDef {
    name: "certificateConfig",
    type_string: "cert.certificateConfig",
    fields: &[f("cert_configs", Ty::Struct(&CERT_CONFIGS))],
};

static SECURE_CONNECT_METADATA: StructDef = StructDef {
    name: "secureConnectMetadata",
    type_string: "cert.secureConnectMetadata",
    fields: &[f("cert_provider_command", Ty::StrSlice)],
};

/// Errors of the sources: `errSourceUnavailable` or a Go text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrcErr {
    Unavailable,
    Go(String),
}

impl SrcErr {
    pub fn text(&self) -> String {
        match self {
            SrcErr::Unavailable => SOURCE_UNAVAILABLE.into(),
            SrcErr::Go(t) => t.clone(),
        }
    }
}

fn dec_text(e: gojson::DecodeError) -> String {
    match e {
        gojson::DecodeError::Go(t) | gojson::DecodeError::Unsupported(t) => t,
    }
}

/// ECP util `guessHomeDir`: `$HOME`, else `user.Current().HomeDir`.
pub(crate) fn guess_home_dir(ctx: &Ctx) -> String {
    let h = ctx.env.get("HOME");
    if !h.is_empty() {
        return h;
    }
    gosys::user::current_home_dir().unwrap_or_default()
}

/// `util.GetDefaultConfigFilePath`: `<home>/.config/gcloud/certificate_config.json`
/// (`%APPDATA%\gcloud\...` on Windows).
fn default_config_file_path(ctx: &Ctx) -> String {
    if cfg!(windows) {
        return gosys::filepath::join(&[
            &ctx.env.get("APPDATA"),
            "gcloud",
            "certificate_config.json",
        ]);
    }
    gosys::filepath::join(&[
        &guess_home_dir(ctx),
        ".config/gcloud",
        "certificate_config.json",
    ])
}

/// `cert.GetConfigFilePath`: the given path, `GOOGLE_API_CERTIFICATE_CONFIG`, or the default.
pub fn config_file_path(ctx: &Ctx, given: &str) -> String {
    if !given.is_empty() {
        return given.to_string();
    }
    let env = ctx.env.get("GOOGLE_API_CERTIFICATE_CONFIG");
    if !env.is_empty() {
        return env;
    }
    default_config_file_path(ctx)
}

/// What `parseCertConfig` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertConfig {
    Workload { cert_path: String, key_path: String },
    Ecp,
}

/// `parseCertConfig(path)`.
pub fn parse_cert_config(path: &str) -> Result<CertConfig, SrcErr> {
    if std::fs::File::open(path).is_err() {
        return Err(SrcErr::Unavailable);
    }
    let data = crate::gofs::read_file(path, None)
        .map_err(|crate::gofs::FsError::Go(t)| SrcErr::Go(t))?;
    let rec = gojson::unmarshal_struct(&data, &CERTIFICATE_CONFIG)
        .map_err(|e| SrcErr::Go(dec_text(e)))?;
    let workload = rec
        .rec("cert_configs")
        .and_then(|c| c.rec("workload"));
    let Some(w) = workload else {
        // No `workload`: an ECP configuration needs a `cert_configs` object with one of
        // its sections and a top-level `libs`.
        let node = gojson::parse(&data).map_err(SrcErr::Go)?;
        let gojson::Kind::Object(top) = &node.kind else {
            // `null`: a nil map.
            return Err(SrcErr::Unavailable);
        };
        // map[string]any: numbers that overflow float64 fail.
        if let Err(e) = gojson::map_lookup(&data, "") {
            return Err(SrcErr::Go(dec_text(e)));
        }
        // map[string]any: the last duplicate key wins.
        let get = |k: &str| top.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v);
        let Some(gojson::Kind::Object(cc)) = get("cert_configs").map(|v| &v.kind) else {
            return Err(SrcErr::Unavailable);
        };
        let has_ecp_section = ["pkcs11", "windows_store", "macos_keychain"]
            .iter()
            .any(|s| cc.iter().any(|(n, _)| n == s));
        if !has_ecp_section || get("libs").is_none() {
            return Err(SrcErr::Unavailable);
        }
        return Ok(CertConfig::Ecp);
    };
    let cert_path = w.str("cert_path");
    let key_path = w.str("key_path");
    if cert_path.is_empty() {
        return Err(SrcErr::Go(
            "certificate configuration is missing the certificate file location".into(),
        ));
    }
    if key_path.is_empty() {
        return Err(SrcErr::Go(
            "certificate configuration is missing the key file location".into(),
        ));
    }
    Ok(CertConfig::Workload {
        cert_path,
        key_path,
    })
}

/// `cert.NewWorkloadX509CertProvider(path)` (an ECP configuration: the ECP provider of the
/// auth library, whose every failure is `errSourceUnavailable`).
pub fn new_workload_provider(ctx: &Ctx, given: &str) -> Result<ClientCert, SrcErr> {
    let path = config_file_path(ctx, given);
    match parse_cert_config(&path)? {
        CertConfig::Ecp => auth_ecp_provider(ctx, &path),
        CertConfig::Workload {
            cert_path,
            key_path,
        } => Ok(ClientCert::Files {
            cert_path,
            key_path,
        }),
    }
}

/// `cert.NewEnterpriseCertificateProxyProvider(path)` (auth library): any failure of
/// `client.Cred` is `errSourceUnavailable`.
fn auth_ecp_provider(ctx: &Ctx, path: &str) -> Result<ClientCert, SrcErr> {
    match crate::ecp::cred(ctx, path) {
        Ok(k) => Ok(ClientCert::Ecp(k)),
        // Not silently unavailable: Go would present the signer's certificate.
        Err(crate::ecp::CredError::NotImplemented(_)) => {
            Err(SrcErr::Go(crate::ecp::NOT_IMPLEMENTED.into()))
        }
        Err(_) => Err(SrcErr::Unavailable),
    }
}

/// `os.ExpandEnv` (`os.Expand` with `os.Getenv`).
pub fn expand_env(ctx: &Ctx, s: &str) -> String {
    expand_env_with(ctx.env.as_ref(), s)
}

/// [`expand_env`] with an environment.
pub fn expand_env_with(env: &dyn crate::Env, s: &str) -> String {
    let b = s.as_bytes();
    let mut buf: Vec<u8> = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while j < b.len() {
        if b.get(j) == Some(&b'$') && j + 1 < b.len() {
            buf.extend_from_slice(b.get(i..j).unwrap_or_default());
            let (name, w) = shell_name(b.get(j + 1..).unwrap_or_default());
            if name.is_empty() && w > 0 {
                // Invalid syntax: eat the characters.
            } else if name.is_empty() {
                // Valid syntax, but $ was not followed by a name: leave the dollar.
                buf.push(b'$');
            } else {
                buf.extend_from_slice(env.get(&String::from_utf8_lossy(name)).as_bytes());
            }
            j += w;
            i = j + 1;
        }
        j += 1;
    }
    if i == 0 {
        return s.to_string();
    }
    buf.extend_from_slice(b.get(i..).unwrap_or_default());
    String::from_utf8_lossy(&buf).into_owned()
}

fn is_shell_special(c: u8) -> bool {
    matches!(c, b'*' | b'#' | b'$' | b'@' | b'!' | b'?' | b'-' | b'0'..=b'9')
}

fn is_alnum(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// `os.getShellName`.
fn shell_name(s: &[u8]) -> (&[u8], usize) {
    match s.first() {
        Some(b'{') => {
            if s.len() > 2 && s.get(1).is_some_and(|&c| is_shell_special(c)) && s.get(2) == Some(&b'}')
            {
                return (s.get(1..2).unwrap_or_default(), 3);
            }
            for i in 1..s.len() {
                if s.get(i) == Some(&b'}') {
                    if i == 1 {
                        return (&[], 2);
                    }
                    return (s.get(1..i).unwrap_or_default(), i + 1);
                }
            }
            (&[], 1)
        }
        Some(&c) if is_shell_special(c) => (s.get(0..1).unwrap_or_default(), 1),
        _ => {
            let mut i = 0;
            while i < s.len() && s.get(i).is_some_and(|&c| is_alnum(c)) {
                i += 1;
            }
            (s.get(..i).unwrap_or_default(), i)
        }
    }
}

/// `exec.Command(cmd[0], cmd[1:]...).Output()` after `os.ExpandEnv` of every element: the
/// helper's stdout, or the `Output` error text.
pub fn run_helper(ctx: &Ctx, cmd: &[String]) -> Result<Vec<u8>, String> {
    run_helper_env(ctx.env.as_ref(), cmd)
}

/// [`run_helper`] with an environment.
pub fn run_helper_env(env: &dyn crate::Env, cmd: &[String]) -> Result<Vec<u8>, String> {
    let cmd: Vec<String> = cmd.iter().map(|c| expand_env_with(env, c)).collect();
    let Some(name) = cmd.first() else {
        return Err("exec: no command".into());
    };
    let path = goexec::command_path(name, &env.get("PATH")).map_err(|e| match e {
        goexec::Error::Go(t) | goexec::Error::Unsupported(t) => t,
    })?;
    let argv: Vec<Vec<u8>> = cmd.iter().map(|s| s.as_bytes().to_vec()).collect();
    let environ = goexec::go_environ(&goexec::startup_environ(), &env.setenv_overlay());
    let spec = goexec::Spec {
        path: path.as_bytes(),
        argv: &argv,
        env: &environ,
        stdin: goexec::Stdin::Null,
        stdout: goexec::Stdout::Capture,
        stderr: goexec::Stderr::Capture,
        timeout: None,
    };
    let fin = goexec::run_spec(&spec).map_err(|e| match e {
        goexec::StartError::Go(t) | goexec::StartError::Unsupported(t) => t,
        goexec::StartError::Errno(n) => format!(
            "fork/exec {path}: {}",
            gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"))
        ),
    })?;
    if let Some(e) = fin.wait_error() {
        return Err(e);
    }
    Ok(fin.stdout)
}

/// `~/.secureConnect/context_aware_metadata.json` (`user.Current().HomeDir`).
fn secure_connect_path() -> Option<String> {
    let home = gosys::user::current_home_dir()?;
    Some(gosys::filepath::join(&[
        &home,
        ".secureConnect",
        "context_aware_metadata.json",
    ]))
}

/// Reads and validates the SecureConnect metadata: the command, or the error.
/// `not_exist_only`: google.golang.org/api treats only a missing file as unavailable.
fn secure_connect_metadata(not_exist_only: bool) -> Result<Vec<String>, SrcErr> {
    let Some(path) = secure_connect_path() else {
        return Err(SrcErr::Unavailable);
    };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            if !not_exist_only || e.kind() == std::io::ErrorKind::NotFound {
                return Err(SrcErr::Unavailable);
            }
            return Err(SrcErr::Go(
                crate::gofs::read_file(&path, None)
                    .err()
                    .map(|crate::gofs::FsError::Go(t)| t)
                    .unwrap_or_else(|| e.to_string()),
            ));
        }
    };
    let q = crate::goquote::quote_str(&path);
    let rec = gojson::unmarshal_struct(&data, &SECURE_CONNECT_METADATA)
        .map_err(|e| SrcErr::Go(format!("cert: could not parse JSON in {q}: {}", dec_text(e))))?;
    let cmd = rec.strs("cert_provider_command").unwrap_or_default();
    if cmd.is_empty() {
        return Err(SrcErr::Go(format!(
            "cert: invalid config in {q}: empty cert_provider_command"
        )));
    }
    Ok(cmd)
}

/// `cert.NewSecureConnectProvider("")` (auth library): the helper runs now; its failure
/// means unavailable, an unparsable output is an error.
fn auth_secure_connect(ctx: &Ctx) -> Result<ClientCert, SrcErr> {
    let cmd = secure_connect_metadata(false)?;
    let Ok(out) = run_helper(ctx, &cmd) else {
        return Err(SrcErr::Unavailable);
    };
    #[cfg(feature = "gohttp")]
    {
        if let Err(e) = gohttp::tls::x509_key_pair(&out, &out) {
            return Err(SrcErr::Go(gohttp_text(e)));
        }
    }
    Ok(ClientCert::Pem(out))
}

/// `cert.DefaultProvider()` of cloud.google.com/go/auth (cached per process).
pub fn auth_default_provider(ctx: &Ctx) -> Result<Option<ClientCert>, String> {
    ctx.process
        .cert_auth
        .get_or_init(|| {
            let r = new_workload_provider(ctx, "")
                .or_else(|e| match e {
                    SrcErr::Unavailable => {
                        auth_ecp_provider(ctx, &config_file_path(ctx, ""))
                    }
                    e => Err(e),
                })
                .or_else(|e| match e {
                    SrcErr::Unavailable => auth_secure_connect(ctx),
                    e => Err(e),
                });
            match r {
                Ok(c) => Ok(Some(c)),
                Err(SrcErr::Unavailable) => Ok(None),
                Err(SrcErr::Go(t)) => Err(t),
            }
        })
        .clone()
}

/// `cert.DefaultSource()` of google.golang.org/api (cached per process): ECP (only
/// `ErrCredUnavailable` falls through), then SecureConnect (the command is not run here).
pub fn api_default_source(ctx: &Ctx) -> Result<Option<ClientCert>, String> {
    ctx.process
        .cert_api
        .get_or_init(|| {
            let r = match crate::ecp::cred(ctx, "") {
                Ok(k) => Ok(ClientCert::Ecp(k)),
                Err(crate::ecp::CredError::Unavailable) => Err(SrcErr::Unavailable),
                Err(crate::ecp::CredError::Go(t)) => Err(SrcErr::Go(t)),
                Err(crate::ecp::CredError::NotImplemented(_)) => {
                    Err(SrcErr::Go(crate::ecp::NOT_IMPLEMENTED.into()))
                }
            }
            .or_else(|e| match e {
                SrcErr::Unavailable => secure_connect_metadata(true).map(ClientCert::Command),
                e => Err(e),
            });
            match r {
                Ok(c) => Ok(Some(c)),
                Err(SrcErr::Unavailable) => Ok(None),
                Err(SrcErr::Go(t)) => Err(t),
            }
        })
        .clone()
}

/// `isClientCertificateEnabled` of cloud.google.com/go/auth: `GOOGLE_API_USE_CLIENT_CERTIFICATE`
/// as `strconv.ParseBool` (an invalid value: off), unset: on in the default universe.
pub fn auth_cert_enabled(ctx: &Ctx, universe: &str) -> bool {
    match ctx.env.lookup("GOOGLE_API_USE_CLIENT_CERTIFICATE") {
        Some(v) => crate::parse_bool(&v) == Some(true),
        None => universe == "googleapis.com",
    }
}

/// `isClientCertificateEnabled` of google.golang.org/api: the value is "true" (any case).
pub fn api_cert_enabled(ctx: &Ctx) -> bool {
    ctx.env
        .get("GOOGLE_API_USE_CLIENT_CERTIFICATE")
        .to_lowercase()
        == "true"
}

/// `getMTLSMode`: `GOOGLE_API_USE_MTLS_ENDPOINT`, else the deprecated `GOOGLE_API_USE_MTLS`,
/// lower-cased; "auto" when unset.
pub fn mtls_mode(ctx: &Ctx) -> String {
    let mut m = ctx.env.get("GOOGLE_API_USE_MTLS_ENDPOINT");
    if m.is_empty() {
        m = ctx.env.get("GOOGLE_API_USE_MTLS");
    }
    if m.is_empty() {
        return "auto".into();
    }
    m.to_lowercase()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    struct NoHttp;
    impl crate::Transport for NoHttp {
        fn round_trip(
            &self,
            _: &crate::Request,
        ) -> Result<crate::Response, crate::HttpError> {
            Err(crate::HttpError::NewRequest("no network in this test".into()))
        }
        fn lookup_host(&self, _: &str) -> Result<Vec<String>, crate::http::LookupFailed> {
            Err(crate::http::LookupFailed)
        }
    }

    fn ctx(env: &[(&str, &str)]) -> Ctx {
        Ctx {
            http: Arc::new(NoHttp),
            env: Arc::new(crate::MapEnv(
                env.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )),
            clock: Arc::new(crate::SystemClock),
            process: Arc::new(crate::ProcessState::new()),
        }
    }

    /// `os.ExpandEnv` as Go 1.27 expands (checked with a Go program).
    #[test]
    fn expand_env_as_go() {
        let c = ctx(&[("HOME", "/h"), ("A", "x"), ("1", "one")]);
        for (i, o) in [
            ("$HOME/bin", "/h/bin"),
            ("${HOME}/bin", "/h/bin"),
            ("a$", "a$"),
            ("$$", ""),
            ("${}", ""),
            ("${", ""),
            ("${A", "A"),
            ("$", "$"),
            ("${A}b$", "xb$"),
            ("x${A }y", "xy"),
            ("$1x", "onex"),
            ("${1}", "one"),
            ("$-a", "a"),
            ("${A}${A}", "xx"),
            ("plain", "plain"),
            ("$ A", "$ A"),
            ("$NOPE.", "."),
        ] {
            assert_eq!(expand_env(&c, i), o, "{i}");
        }
    }

    #[test]
    fn cert_config_as_go() {
        let d = std::env::temp_dir().join(format!("gcpauth-cert-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = |n: &str, body: &str| {
            let f = d.join(n);
            std::fs::write(&f, body).unwrap();
            f.to_string_lossy().into_owned()
        };
        assert_eq!(
            parse_cert_config(&p(
                "w.json",
                r#"{"cert_configs":{"workload":{"cert_path":"/c","key_path":"/k"}}}"#
            )),
            Ok(CertConfig::Workload {
                cert_path: "/c".into(),
                key_path: "/k".into()
            })
        );
        assert_eq!(
            parse_cert_config(&p("nc.json", r#"{"cert_configs":{"workload":{"key_path":"/k"}}}"#)),
            Err(SrcErr::Go(
                "certificate configuration is missing the certificate file location".into()
            ))
        );
        assert_eq!(
            parse_cert_config(&p("nk.json", r#"{"cert_configs":{"workload":{"cert_path":"/c"}}}"#)),
            Err(SrcErr::Go(
                "certificate configuration is missing the key file location".into()
            ))
        );
        assert_eq!(
            parse_cert_config(&p(
                "ecp.json",
                r#"{"cert_configs":{"pkcs11":{}},"libs":{"ecp":"/x"}}"#
            )),
            Ok(CertConfig::Ecp)
        );
        assert_eq!(
            parse_cert_config(&p("nolibs.json", r#"{"cert_configs":{"pkcs11":{}}}"#)),
            Err(SrcErr::Unavailable)
        );
        assert_eq!(parse_cert_config(&p("null.json", "null")), Err(SrcErr::Unavailable));
        assert_eq!(
            parse_cert_config(&d.join("missing.json").to_string_lossy()),
            Err(SrcErr::Unavailable)
        );
        assert!(matches!(parse_cert_config(&p("bad.json", "{")), Err(SrcErr::Go(_))));
        let _ = std::fs::remove_dir_all(&d);
    }
}
