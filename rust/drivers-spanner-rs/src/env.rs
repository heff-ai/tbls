//! What `cloudspanner.NewClient` and grpc-go take from the environment.

use std::sync::Arc;

use gcpauth::Env;

use crate::client::Config;
use crate::grpc::Endpoint;
use crate::{Error, Result};

/// Go `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn unsupported(why: impl Into<String>) -> Error {
    Error::Unsupported(why.into())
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
    /// Reads the variables and declines the configurations that change behavior in ways not
    /// reproduced.
    pub fn from_env(env: &dyn Env) -> Result<Settings> {
        let lookup = |k: &str| env.lookup(k);
        let get = |k: &str| env.get(k);
        for k in [
            "SPANNER_EMULATOR_HOST",
            "SPANNER_OPTIMIZER_VERSION",
            "SPANNER_OPTIMIZER_STATISTICS_PACKAGE",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            if env.non_utf8(k) {
                return Err(unsupported(format!("{k} is not valid UTF-8")));
            }
        }
        if parse_bool(&get("GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS")) == Some(true) {
            return Err(unsupported(
                "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS: DirectPath (xDS, ALTS) is not reproduced",
            ));
        }
        if parse_bool(&get("GOOGLE_SPANNER_EXPERIMENTAL_LOCATION_API")) == Some(true) {
            return Err(unsupported(
                "GOOGLE_SPANNER_EXPERIMENTAL_LOCATION_API: location-aware routing is not reproduced",
            ));
        }
        // enableLogClientOptions: the client options are logged to stderr.
        let log_options = match lookup("GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS")
            .and_then(|v| parse_bool(&v))
        {
            Some(b) => b,
            None => lookup("GOOGLE_CLOUD_SPANNER_DISABLE_LOG_CLIENT_OPTIONS")
                .and_then(|v| parse_bool(&v))
                .is_some_and(|b| !b),
        };
        // enableLogClientOptions: NewClient prints its options with log.Printf
        // (crate::logging::client_options_line).
        if !get("SPANNER_DISABLE_AUTO_TAGGING").eq_ignore_ascii_case("true")
            && get("SPANNER_ENABLE_AUTO_TAGGING").eq_ignore_ascii_case("true")
        {
            return Err(unsupported(
                "SPANNER_ENABLE_AUTO_TAGGING: request tags from Go call stacks are not reproduced",
            ));
        }
        // grpc-go's logger (`grpclog.newLoggerV2`): "" / ERROR / error keep the default
        // (errors only; none on the paths reproduced), any other value but WARNING / INFO
        // turns everything off (nothing printed either). The verbosity and the JSON
        // formatter only change INFO / WARNING lines. WARNING and INFO print the channel's
        // connectivity diagnostics from several goroutines (subchannel reconnect loops with
        // jittered backoff, channel ids taken in a racy order): declined.
        if crate::logging::grpc_severity_declined(&get("GRPC_GO_LOG_SEVERITY_LEVEL")) {
            return Err(unsupported(
                "GRPC_GO_LOG_SEVERITY_LEVEL=WARNING/INFO: grpc-go's channel diagnostics are not reproduced",
            ));
        }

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
        let ep = if self.emulator_host.is_empty() {
            if !self.universe_domain.is_empty() && self.universe_domain != "googleapis.com" {
                return Err(unsupported(
                    "GOOGLE_CLOUD_UNIVERSE_DOMAIN: non-default universe endpoints are not reproduced",
                ));
            }
            Endpoint::Tls {
                addr: "spanner.googleapis.com:443".into(),
                server_name: "spanner.googleapis.com".into(),
                proxy: None,
            }
        } else {
            let h = &self.emulator_host;
            let addr = ["http://", "https://", "passthrough:///"]
                .iter()
                .find_map(|p| h.strip_prefix(p))
                .unwrap_or(h);
            if addr.is_empty() {
                return Err(unsupported("SPANNER_EMULATOR_HOST without an address"));
            }
            Endpoint::Plain {
                addr: addr.to_string(),
                proxy: None,
            }
        };
        let mut ep = ep;
        let (Endpoint::Plain { addr, proxy } | Endpoint::Tls { addr, proxy, .. }) = &mut ep;
        // grpc-go dials through `http.ProxyFromEnvironment` for `https://<addr>` (also for
        // passthrough targets) with an HTTP CONNECT tunnel.
        let u = gohttp::url::Url {
            scheme: "https".into(),
            host: addr.clone(),
            ..gohttp::url::Url::default()
        };
        let p = match self.proxy.proxy_func().proxy_for_url(&u) {
            Ok(p) => p,
            Err(e) => return Err(unsupported(format!("proxy configuration: {e:?}"))),
        };
        if let Some(p) = p {
            if p.scheme != "http" {
                return Err(unsupported(format!(
                    "gRPC through a {} proxy is not reproduced",
                    p.scheme
                )));
            }
            if gonet::dial::split_host_port(&p.host).is_err() {
                return Err(unsupported(
                    "HTTPS_PROXY without a port: grpc-go's default not reproduced",
                ));
            }
            let authorization = p.user.as_ref().map(|u| {
                format!(
                    "Basic {}",
                    crate::grpc::base64_encode(format!("{}:{}", u.username, u.password).as_bytes())
                )
            });
            *proxy = Some(crate::grpc::Proxy {
                addr: p.host.clone(),
                authorization,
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
