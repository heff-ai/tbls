//! What `cloudspanner.NewClient` and grpc-go take from the environment.

use std::sync::Arc;

use gcpauth::Env;

use crate::Result;
use crate::client::Config;
use crate::grpc::Endpoint;

/// Go `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// `os.Getenv(key)`, a value that is not UTF-8 read with U+FFFD for its invalid bytes.
fn lossy(env: &dyn Env, key: &str) -> String {
    if env.non_utf8(key) {
        return std::env::var_os(key)
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    env.get(key)
}

/// The environment-dependent client settings.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub emulator_host: String,
    pub config: Config,
    /// `httpproxy.FromEnvironment()` as grpc-go reads it.
    pub proxy: gohttp::proxy::Config,
    pub universe_domain: String,
    /// `GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS` / `..._DISABLE_...`: the options
    /// line NewClient logs, when enabled.
    pub log_client_options: Option<ClientOptionsLog>,
    /// grpc-go's logger configuration.
    pub grpc_log: crate::grpclog::GrpcLog,
}

/// The values of NewClient's `-----Client Options--------` line that depend on the
/// environment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientOptionsLog {
    /// `!config.DisableNativeMetrics` (`SPANNER_DISABLE_BUILTIN_METRICS`).
    pub builtin_metrics: bool,
    /// `isGRPCBuiltInMetricsEnabled` (`SPANNER_DISABLE_DIRECT_ACCESS_GRPC_BUILTIN_METRICS`).
    pub grpc_metrics: bool,
}

impl Settings {
    /// Reads the variables.
    pub fn from_env(env: &dyn Env) -> Result<Settings> {
        let lookup = |k: &str| env.lookup(k);
        // A value that is not valid UTF-8 is read with its invalid bytes as U+FFFD (Go keeps
        // the bytes: an endpoint or proxy that cannot be valid either way fails as in Go).
        // GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS=true (DirectPath over xDS/ALTS, only inside
        // Google Cloud; elsewhere grpc-go's google-c2p resolver falls back to DNS and TLS) and
        // GOOGLE_SPANNER_EXPERIMENTAL_LOCATION_API=true (location-aware routing hints) reach
        // the same database through the public endpoint: the port uses it (same results).
        // SPANNER_ENABLE_AUTO_TAGGING=true: Go tags requests with names taken from its own
        // call stacks; the server only records them, the port sends no tag (deterministic).
        // enableLogClientOptions: the client options are logged to stderr.
        let log_options = match lookup("GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS")
            .and_then(|v| parse_bool(&v))
        {
            Some(b) => b,
            None => lookup("GOOGLE_CLOUD_SPANNER_DISABLE_LOG_CLIENT_OPTIONS")
                .and_then(|v| parse_bool(&v))
                .is_some_and(|b| !b),
        };
        // grpc-go's logger: `crate::grpclog` (WARNING / INFO lines of the channels).
        let grpc_log = crate::grpclog::GrpcLog::from_env(&|k: &str| lossy(env, k));
        let get = |k: &str| lossy(env, k);

        let afe_false = get("SPANNER_DISABLE_AFE_SERVER_TIMING").eq_ignore_ascii_case("false");
        let afe_disabled = parse_bool(&get("SPANNER_DISABLE_AFE_SERVER_TIMING")) == Some(true);
        let config = Config {
            optimizer_version: get("SPANNER_OPTIMIZER_VERSION"),
            optimizer_statistics_package: get("SPANNER_OPTIMIZER_STATISTICS_PACKAGE"),
            end_to_end_tracing: get("SPANNER_ENABLE_END_TO_END_TRACING")
                .eq_ignore_ascii_case("true"),
            afe_server_timing: afe_false && !afe_disabled,
        };
        let any = |names: &[&str]| {
            names
                .iter()
                .map(|n| get(n))
                .find(|v| !v.is_empty())
                .unwrap_or_default()
        };
        let proxy = gohttp::proxy::Config {
            http_proxy: any(&["HTTP_PROXY", "http_proxy"]),
            https_proxy: any(&["HTTPS_PROXY", "https_proxy"]),
            no_proxy: any(&["NO_PROXY", "no_proxy"]),
            cgi: !get("REQUEST_METHOD").is_empty(),
        };
        let grpc_off = get("SPANNER_DISABLE_DIRECT_ACCESS_GRPC_BUILTIN_METRICS");
        let log_client_options = log_options.then(|| ClientOptionsLog {
            builtin_metrics: parse_bool(&get("SPANNER_DISABLE_BUILTIN_METRICS")) != Some(true),
            grpc_metrics: grpc_off.eq_ignore_ascii_case("false")
                && parse_bool(&grpc_off) != Some(true),
        });
        Ok(Settings {
            log_client_options,
            grpc_log,
            emulator_host: get("SPANNER_EMULATOR_HOST"),
            config,
            proxy,
            universe_domain: get("GOOGLE_CLOUD_UNIVERSE_DOMAIN"),
        })
    }

    pub fn client_config(&self) -> Config {
        self.config.clone()
    }

    /// The gRPC target: the emulator (`passthrough:///` + the host without
    /// `http://`/`https://`/`passthrough:///`, insecure) or `spanner.googleapis.com:443`.
    pub fn endpoint(&self) -> Result<Endpoint> {
        self.endpoint_with(None, None)
    }

    /// [`Settings::endpoint`] with the auth library's transport decision (the mTLS endpoint
    /// and the client certificate of `GetGRPCTransportCredsAndEndpoint`).
    pub fn endpoint_with(
        &self,
        plan: Option<&gcpauth::TransportPlan>,
        env: Option<std::sync::Arc<dyn gcpauth::Env>>,
    ) -> Result<Endpoint> {
        let ep = if self.emulator_host.is_empty() {
            // The endpoint template `spanner.UNIVERSE_DOMAIN:443`, or the auth library's
            // choice (`spanner.mtls.googleapis.com:443`).
            let ud = if self.universe_domain.is_empty() {
                "googleapis.com"
            } else {
                self.universe_domain.as_str()
            };
            let addr = match plan {
                Some(p) if !p.endpoint.is_empty() => p.endpoint.clone(),
                _ => format!("spanner.{ud}:443"),
            };
            // grpc-go's authority without the port is the TLS server name.
            let server_name = gonet::dial::split_host_port(&addr)
                .map(|(h, _)| h)
                .unwrap_or_else(|_| addr.clone());
            let client_cert =
                plan.and_then(|p| p.client_cert.as_ref())
                    .map(|c| match c.tls_certificate() {
                        Ok(c) => crate::grpc::ClientCert::Cert(Box::new(c)),
                        Err(e) => crate::grpc::ClientCert::Error(e),
                    });
            Endpoint::Tls {
                addr,
                server_name,
                proxy: None,
                client_cert,
                s2a: plan
                    .and_then(|p| p.s2a.clone())
                    .zip(env)
                    .map(|(plan, env)| crate::grpc::S2a { plan, env }),
            }
        } else {
            let h = &self.emulator_host;
            let addr = ["http://", "https://", "passthrough:///"]
                .iter()
                .find_map(|p| h.strip_prefix(p))
                .unwrap_or(h);
            // An empty address (a scheme only) is dialed as it is: every attempt fails
            // (`missing address`) until the deadline, as in Go.
            Endpoint::Plain {
                addr: addr.to_string(),
                proxy: None,
            }
        };
        let mut ep = ep;
        let (Endpoint::Plain { addr, proxy } | Endpoint::Tls { addr, proxy, .. }) = &mut ep else {
            // DirectPath endpoints are made by the caller (`lib.rs`), never here (X).
            return Ok(ep);
        };
        // grpc-go dials through `http.ProxyFromEnvironment` for `https://<addr>` (also for
        // passthrough targets) with an HTTP CONNECT tunnel.
        let u = gohttp::url::Url {
            scheme: "https".into(),
            host: addr.clone(),
            ..gohttp::url::Url::default()
        };
        let p = match self.proxy.proxy_func().proxy_for_url(&u) {
            Ok(p) => p,
            Err(e) => {
                // The delegating resolver fails: every connection attempt fails until the
                // RPC deadline (grpc-go's resolver error).
                *proxy = Some(crate::grpc::Proxy {
                    addr: String::new(),
                    authorization: None,
                    error: Some(format!(
                        "delegating_resolver: failed to determine proxy URL for target {:?}: {e:?}",
                        addr
                    )),
                });
                return Ok(ep);
            }
        };
        if let Some(p) = p {
            // grpc-go resolves the proxy URL's host with its DNS resolver (default port 443)
            // and does an HTTP CONNECT whatever the URL's scheme.
            let host = if gonet::dial::split_host_port(&p.host).is_err() {
                format!("{}:443", p.host)
            } else {
                p.host.clone()
            };
            let authorization = p.user.as_ref().map(|u| {
                format!(
                    "Basic {}",
                    crate::grpc::base64_encode(format!("{}:{}", u.username, u.password).as_bytes())
                )
            });
            *proxy = Some(crate::grpc::Proxy {
                addr: host,
                authorization,
                error: None,
            });
        }
        Ok(ep)
    }
}

/// An environment with one variable overridden.
pub struct Forced {
    pub inner: Arc<dyn Env>,
    pub key: &'static str,
    pub value: &'static str,
}

impl Env for Forced {
    fn lookup(&self, key: &str) -> Option<String> {
        if key == self.key {
            return Some(self.value.to_string());
        }
        self.inner.lookup(key)
    }
    fn non_utf8(&self, key: &str) -> bool {
        key != self.key && self.inner.non_utf8(key)
    }
}
