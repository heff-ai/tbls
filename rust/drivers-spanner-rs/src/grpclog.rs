//! grpc-go's own logger (`grpclog`, v1.84.0) as `GRPC_GO_LOG_SEVERITY_LEVEL`,
//! `GRPC_GO_LOG_VERBOSITY_LEVEL` and `GRPC_GO_LOG_FORMATTER` configure it: `WARNING` /
//! `warning` prints warnings, `INFO` / `info` also the info lines (channelz traces of the
//! client's four channels); verbosity 2 or more adds the resolver / balancer / transport
//! details; `json` prints `{"message":...,"severity":...}` without the date.
//!
//! The lines are the ones grpc-go prints for the Spanner client's channels: creation (target,
//! authority, pick_first, subchannel), connectivity changes (CONNECTING, READY,
//! TRANSIENT_FAILURE with `addrConn.createTransport failed` warnings, IDLE), and shutdown at
//! `Close`. Go prints them from several goroutines in an order that varies between runs;
//! the port prints them in one fixed order Go also produces (each channel's creation block in
//! turn, a subchannel's outcome when the port's connection attempt ends, the shutdown blocks
//! channel by channel). Object addresses Go prints at verbosity 2 (`0xc000...`) are fixed
//! placeholders. The built-in metrics exporter's `monitoring.googleapis.com` channel is not
//! created (ADR-019), so it has no lines.

use std::io::Write;

/// The logger's configuration (grpc-go `newLoggerV2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrpcLog {
    info: bool,
    warning: bool,
    verbosity: i64,
    json: bool,
}

impl GrpcLog {
    /// From the environment (`os.Getenv`).
    pub fn from_env(get: &dyn Fn(&str) -> String) -> GrpcLog {
        let (info, warning) = match get("GRPC_GO_LOG_SEVERITY_LEVEL").as_str() {
            "INFO" | "info" => (true, true),
            "WARNING" | "warning" => (false, true),
            _ => (false, false),
        };
        // strconv.Atoi: an error leaves 0.
        let verbosity = get("GRPC_GO_LOG_VERBOSITY_LEVEL")
            .parse::<i64>()
            .ok()
            .filter(|_| {
                let v = get("GRPC_GO_LOG_VERBOSITY_LEVEL");
                let d = v.strip_prefix(['+', '-']).unwrap_or(&v);
                !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
            })
            .unwrap_or(0);
        GrpcLog {
            info,
            warning,
            verbosity,
            json: get("GRPC_GO_LOG_FORMATTER").eq_ignore_ascii_case("json"),
        }
    }

    /// Whether anything (info or warning) is printed.
    pub fn on(&self) -> bool {
        self.info || self.warning
    }

    fn emit(&self, severity: &str, msg: &str) {
        let line = if self.json {
            // json.Marshal(map[string]string{...}): keys sorted, HTML-escaped strings.
            let mut s = String::from("{\"message\":");
            gcpauth::gojson::append_string(&mut s, msg);
            s.push_str(",\"severity\":");
            gcpauth::gojson::append_string(&mut s, severity);
            s.push('}');
            s
        } else {
            format!("{} {severity}: {msg}", lstd_date())
        };
        let mut out = line.into_bytes();
        out.push(b'\n');
        let _ = std::io::stderr().write_all(&out);
    }

    pub fn info(&self, msg: &str) {
        if self.info {
            self.emit("INFO", msg);
        }
    }

    /// `logger.V(2)` info lines.
    pub fn info_v2(&self, msg: &str) {
        if self.info && self.verbosity >= 2 {
            self.emit("INFO", msg);
        }
    }

    pub fn warning(&self, msg: &str) {
        if self.warning {
            self.emit("WARNING", msg);
        }
    }
}

/// `log.LstdFlags`: the local date and time, `2006/01/02 15:04:05`.
fn lstd_date() -> String {
    use tbls_expr::gotime;
    let tz = std::env::var_os("TZ").map(|v| v.to_string_lossy().into_owned());
    let loc = std::sync::Arc::new(gotime::local_for_tz(tz.as_deref()));
    String::from_utf8_lossy(&gotime::now().in_(loc).format(b"2006/01/02 15:04:05")).into_owned()
}

/// Placeholder for an object address Go prints with `%p` (verbosity 2).
fn ptr(kind: u64, channel: u64) -> String {
    format!("0xc0000{kind:x}{channel:x}000")
}

/// `resolver.State` as grpc-go's `pretty.ToJSON` prints it (one address).
fn resolver_state(addr: &str, indent: &str) -> String {
    let a = |pad: &str| {
        format!(
            "{pad}{{\n{pad}  \"Addr\": {},\n{pad}  \"ServerName\": \"\",\n{pad}  \"Attributes\": null,\n{pad}  \"BalancerAttributes\": null,\n{pad}  \"Metadata\": null\n{pad}}}",
            json_str(addr)
        )
    };
    let s = format!(
        "{{\n  \"Addresses\": [\n{}\n  ],\n  \"Endpoints\": [\n    {{\n      \"Addresses\": [\n{}\n      ],\n      \"Attributes\": null\n    }}\n  ],\n  \"ServiceConfig\": null,\n  \"Attributes\": null\n}}",
        a("    "),
        a("        ")
    );
    s.replace('\n', &format!("\n{indent}"))
}

fn json_str(s: &str) -> String {
    let mut o = String::new();
    gcpauth::gojson::append_string(&mut o, s);
    o
}

/// The channels' state as the logger reports it.
#[derive(Debug, Default)]
pub struct Channels {
    pub log: GrpcLog,
    /// `original dial target` (`passthrough:///host:port` for the emulator, `host:port`).
    pub target: String,
    /// The channel authority (`host:port`).
    pub authority: String,
    /// The address the subchannel connects to (the proxy's with `HTTPS_PROXY`).
    pub pick: String,
    started: bool,
    /// Per pool channel (1..=4): the last connection error (`desc`), READY reached.
    last_error: [Option<String>; 4],
    ready: [bool; 4],
    channel_tf: [bool; 4],
}

fn ids(channel: u64) -> (u64, u64) {
    (2 * channel - 1, 2 * channel)
}

impl Channels {
    pub fn new(log: GrpcLog, target: String, authority: String, pick: String) -> Self {
        Channels {
            log,
            target,
            authority,
            pick,
            ..Channels::default()
        }
    }

    /// `NewClient`'s four `grpc.NewClient` + `Connect()`: each channel's creation block.
    pub fn start(&mut self) {
        if self.started || !self.log.on() {
            return;
        }
        self.started = true;
        let l = self.log;
        for k in 1..=4u64 {
            let (c, s) = ids(k);
            l.info(&format!(
                "[core] original dial target is: {}",
                json_str(&self.target)
            ));
            l.info(&format!(
                "[core] [Channel #{c}] Channel created for target {}",
                json_str(&self.target)
            ));
            let path = self
                .target
                .strip_prefix("passthrough:///")
                .unwrap_or(&self.target);
            l.info(&format!(
                "[core] [Channel #{c}] parsed dial target is: resolver.Target{{URL:url.URL{{Scheme:\"passthrough\", Opaque:\"\", User:(*url.Userinfo)(nil), Host:\"\", Path:{}, Fragment:\"\", RawQuery:\"\", RawPath:\"\", RawFragment:\"\", ForceQuery:false, OmitHost:false}}}}",
                json_str(&format!("/{path}"))
            ));
            l.info(&format!(
                "[core] [Channel #{c}] Channel authority set to {}",
                json_str(&self.authority)
            ));
            l.info(&format!(
                "[core] [Channel #{c}] Channel Connectivity change to CONNECTING"
            ));
            l.info_v2(&format!(
                "[core] [Channel #{c}] Resolver state updated: {} (resolver returned new addresses)",
                resolver_state(&self.pick, "")
            ));
            l.info(&format!(
                "[core] [Channel #{c}] Channel switches to new LB policy \"pick_first\""
            ));
            l.info_v2(&format!(
                "[pick-first-leaf-lb] [pick-first-leaf-lb {}] Received new config {{\n  \"shuffleAddressList\": false\n}}, resolver state {}",
                ptr(1, k),
                resolver_state(&self.pick, "")
            ));
            l.info(&format!(
                "[core] [Channel #{c} SubChannel #{s}] Subchannel created"
            ));
            l.info(&format!("[core] [Channel #{c}] Channel exiting idle mode"));
            l.info(&format!(
                "[core] [Channel #{c} SubChannel #{s}] Subchannel Connectivity change to CONNECTING"
            ));
            l.info(&format!(
                "[core] [Channel #{c} SubChannel #{s}] Subchannel picks a new address {} to connect",
                json_str(&self.pick)
            ));
        }
    }

    fn index(channel: u64) -> Option<usize> {
        usize::try_from(channel)
            .ok()
            .filter(|c| (1..=4).contains(c))
            .map(|c| c - 1)
    }

    /// A connection attempt of pool channel `channel` is starting (after a failure: the
    /// subchannel leaves TRANSIENT_FAILURE through IDLE).
    pub fn attempt(&mut self, channel: u64) {
        let Some(i) = Self::index(channel) else {
            return;
        };
        let Some(e) = self.last_error.get(i).cloned().flatten() else {
            return;
        };
        let (c, s) = ids(channel);
        let l = self.log;
        l.info(&format!(
            "[core] [Channel #{c} SubChannel #{s}] Subchannel Connectivity change to IDLE, last error: connection error: desc = {}",
            json_str(&e)
        ));
        l.info(&format!(
            "[core] [Channel #{c} SubChannel #{s}] Subchannel Connectivity change to CONNECTING"
        ));
        l.info(&format!(
            "[core] [Channel #{c} SubChannel #{s}] Subchannel picks a new address {} to connect",
            json_str(&self.pick)
        ));
    }

    /// The attempt failed with `desc` (grpc-go's `ConnectionError.Desc`).
    pub fn failed(&mut self, channel: u64, desc: &str) {
        let Some(i) = Self::index(channel) else {
            return;
        };
        let (c, s) = ids(channel);
        let l = self.log;
        l.warning(&format!(
            "[core] [Channel #{c} SubChannel #{s}] grpc: addrConn.createTransport failed to connect to {{Addr: {}, ServerName: {}, }}. Err: connection error: desc = {}",
            json_str(&self.pick),
            json_str(&self.authority),
            json_str(desc)
        ));
        l.info(&format!(
            "[core] [Channel #{c} SubChannel #{s}] Subchannel Connectivity change to TRANSIENT_FAILURE, last error: connection error: desc = {}",
            json_str(desc)
        ));
        if let Some(tf) = self.channel_tf.get_mut(i)
            && !*tf
        {
            *tf = true;
            l.info(&format!(
                "[core] [Channel #{c}] Channel Connectivity change to TRANSIENT_FAILURE"
            ));
        }
        if let Some(e) = self.last_error.get_mut(i) {
            *e = Some(desc.to_string());
        }
    }

    /// The attempt succeeded.
    pub fn ready(&mut self, channel: u64) {
        let Some(i) = Self::index(channel) else {
            return;
        };
        if self.ready.get(i).copied().unwrap_or(true) {
            return;
        }
        if let Some(r) = self.ready.get_mut(i) {
            *r = true;
        }
        if let Some(e) = self.last_error.get_mut(i) {
            *e = None;
        }
        let (c, s) = ids(channel);
        let l = self.log;
        l.info(&format!(
            "[core] [Channel #{c} SubChannel #{s}] Subchannel Connectivity change to READY"
        ));
        l.info_v2(&format!(
            "[pick-first-leaf-lb] [pick-first-leaf-lb {}] SubConn {} reported connectivity state READY and the health listener is disabled. Transitioning SubConn to READY.",
            ptr(1, channel),
            ptr(2, channel)
        ));
        l.info(&format!(
            "[core] [Channel #{c}] Channel Connectivity change to READY"
        ));
    }

    /// `client.Close()`: every channel shuts down.
    pub fn close(&mut self) {
        if !self.started {
            return;
        }
        self.started = false;
        let l = self.log;
        for k in 1..=4u64 {
            let (c, s) = ids(k);
            l.info(&format!(
                "[core] [Channel #{c}] Channel Connectivity change to SHUTDOWN"
            ));
            l.info(&format!("[core] [Channel #{c}] Closing the name resolver"));
            l.info(&format!("[core] [Channel #{c}] ccBalancerWrapper: closing"));
            l.info(&format!(
                "[core] [Channel #{c} SubChannel #{s}] Subchannel Connectivity change to SHUTDOWN"
            ));
            l.info(&format!(
                "[core] [Channel #{c} SubChannel #{s}] Subchannel deleted"
            ));
            let i = usize::try_from(k - 1).unwrap_or(0);
            if self.ready.get(i).copied().unwrap_or(false) {
                let t = ptr(3, k);
                l.info_v2(&format!(
                    "[transport] [client-transport {t}] Closing: rpc error: code = Canceled desc = grpc: the client connection is closing"
                ));
                l.info_v2(&format!(
                    "[transport] [client-transport {t}] loopyWriter exiting with error: rpc error: code = Canceled desc = grpc: the client connection is closing"
                ));
            }
            l.info(&format!("[core] [Channel #{c}] Channel deleted"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_default()
            }
        };
        let l = GrpcLog::from_env(&env(&[("GRPC_GO_LOG_SEVERITY_LEVEL", "INFO")]));
        assert!(l.info && l.warning && !l.json && l.verbosity == 0);
        let l = GrpcLog::from_env(&env(&[
            ("GRPC_GO_LOG_SEVERITY_LEVEL", "warning"),
            ("GRPC_GO_LOG_VERBOSITY_LEVEL", "99"),
            ("GRPC_GO_LOG_FORMATTER", "JSON"),
        ]));
        assert!(!l.info && l.warning && l.json && l.verbosity == 99);
        assert!(!GrpcLog::from_env(&env(&[("GRPC_GO_LOG_SEVERITY_LEVEL", "Info")])).on());
        assert!(!GrpcLog::from_env(&env(&[])).on());
    }

    #[test]
    fn resolver_state_text() {
        // As grpc-go prints it (verbosity 2, recorded from Go 1.27.3 / grpc-go 1.84.0).
        let want = "{\n  \"Addresses\": [\n    {\n      \"Addr\": \"localhost:19110\",\n      \"ServerName\": \"\",\n      \"Attributes\": null,\n      \"BalancerAttributes\": null,\n      \"Metadata\": null\n    }\n  ],\n  \"Endpoints\": [\n    {\n      \"Addresses\": [\n        {\n          \"Addr\": \"localhost:19110\",\n          \"ServerName\": \"\",\n          \"Attributes\": null,\n          \"BalancerAttributes\": null,\n          \"Metadata\": null\n        }\n      ],\n      \"Attributes\": null\n    }\n  ],\n  \"ServiceConfig\": null,\n  \"Attributes\": null\n}";
        assert_eq!(resolver_state("localhost:19110", ""), want);
    }
}
