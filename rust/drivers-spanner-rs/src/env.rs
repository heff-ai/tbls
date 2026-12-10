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
        if log_options {
            return Err(unsupported(
                "GOOGLE_CLOUD_SPANNER_*_LOG_CLIENT_OPTIONS: Go logs the client options to stderr",
            ));
        }
        if !get("SPANNER_DISABLE_AUTO_TAGGING").eq_ignore_ascii_case("true")
            && get("SPANNER_ENABLE_AUTO_TAGGING").eq_ignore_ascii_case("true")
        {
            return Err(unsupported(
                "SPANNER_ENABLE_AUTO_TAGGING: request tags from Go call stacks are not reproduced",
            ));
        }
        for k in [
            "GRPC_GO_LOG_SEVERITY_LEVEL",
            "GRPC_GO_LOG_VERBOSITY_LEVEL",
            "GOOGLE_SDK_GO_LOGGING_LEVEL",
        ] {
            if !get(k).is_empty() {
                return Err(unsupported(format!(
                    "{k}: grpc-go / Google SDK logging to stderr is not reproduced"
                )));
            }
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
        Ok(Settings {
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
            }
        };
        let addr = match &ep {
            Endpoint::Plain { addr } | Endpoint::Tls { addr, .. } => addr,
        };
        // grpc-go dials through `http.ProxyFromEnvironment` for `https://<addr>` (also for
        // passthrough targets) with an HTTP CONNECT tunnel.
        match self.proxy.proxy_for("https", addr) {
            Ok(None) => Ok(ep),
            Ok(Some(p)) => Err(unsupported(format!(
                "gRPC through the proxy {p} (HTTPS_PROXY) is not reproduced"
            ))),
            Err(e) => Err(unsupported(format!("proxy configuration: {e}"))),
        }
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
