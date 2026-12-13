//! DirectPath's `google-c2p` resolver (google.golang.org/grpc v1.84.0
//! `xds/googledirectpath`): the bootstrap it builds (Traffic Director at
//! `directpath-pa.<universe>`, `google_default` channel credentials, the C2P node with the
//! instance zone and IPv6 capability from the metadata server), and the xDS client and
//! resolver steps a gRPC channel takes with it: one ADS stream that fetches the Listener for
//! the target, its RouteConfiguration, the Clusters (aggregate, EDS, LOGICAL_DNS) and their
//! ClusterLoadAssignments; then per RPC the route's cluster and that cluster's prioritized
//! endpoints, each with the cluster name that selects ALTS or TLS
//! (`credentials/google.isDirectPathCluster`).
//!
//! The resolution is done once per channel, when it first connects (tbls is a short-lived
//! client; grpc-go keeps the stream open for later updates). Among a priority's endpoints the
//! choice is a rotation (grpc-go's round_robin / weighted pickers spread RPCs over them: the
//! same backends, a different spread).

pub mod resources;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::h2bidi::Channel;
use crate::pb::{Enc, Msg};
use resources::{
    Action, Cluster, ClusterKind, HeaderMatch, Listener, Locality, PathMatch, RouteConfig,
};

/// `c2pAuthority`.
pub const C2P_AUTHORITY: &str = "traffic-director-c2p.xds.googleapis.com";
const ADS: &str =
    "/envoy.service.discovery.v3.AggregatedDiscoveryService/StreamAggregatedResources";
const IPV6_CAPABLE: &str = "TRAFFICDIRECTOR_DIRECTPATH_C2P_IPV6_CAPABLE";
/// The xDS client's watch expiry timer (`defaultWatchExpiryTimeout`).
const WATCH_EXPIRY: Duration = Duration::from_secs(15);
/// `grpc.Version` of the grpc-go the Go build uses.
pub const GRPC_VERSION: &str = "1.84.0";

pub use crate::DirectPathPlan;

/// Where the resolver's peers are (Go's fixed addresses; tests point them at fakes).
#[derive(Clone)]
pub struct Settings {
    /// The Traffic Director target (`getXdsServerURI`).
    pub td_target: String,
    /// `http://metadata.google.internal` (zone and IPv6 lookups).
    pub metadata_base: String,
    /// Roots for the TLS connections (Traffic Director, CFE backends; None: the system
    /// roots, as grpc-go's `google_default` credentials use).
    pub roots: Option<gohttp::x509::CertPool>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("td_target", &self.td_target)
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Go's values: `GRPC_TEST_ONLY_GOOGLE_C2P_RESOLVER_TRAFFIC_DIRECTOR_URI` when set, else
    /// `dns:///directpath-pa.<universe>` (the universe grpctransport sets, googleapis.com).
    pub fn from_env(env: &dyn crate::Env) -> Settings {
        let td = env.get("GRPC_TEST_ONLY_GOOGLE_C2P_RESOLVER_TRAFFIC_DIRECTOR_URI");
        Settings {
            td_target: if td.is_empty() {
                "dns:///directpath-pa.googleapis.com".into()
            } else {
                td
            },
            metadata_base: "http://metadata.google.internal".into(),
            roots: None,
        }
    }
}

/// `percentEncode` (url.PathEscape per `/`-separated segment).
fn percent_encode(t: &str) -> String {
    t.split('/')
        .map(|seg| {
            let mut o = String::new();
            for b in seg.bytes() {
                let keep = b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'-' | b'_'
                            | b'.'
                            | b'~'
                            | b'$'
                            | b'&'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                            | b':'
                            | b'@'
                    );
                if keep {
                    o.push(char::from(b));
                } else {
                    o.push_str(&format!("%{b:02X}"));
                }
            }
            o
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The Listener resource name for the target (the authority's default template).
pub fn listener_name(target: &str) -> String {
    format!(
        "xdstp://{C2P_AUTHORITY}/envoy.config.listener.v3.Listener/{}",
        percent_encode(target)
    )
}

/// `getFromMetadata` (10 s timeout, `Metadata-Flavor: Google`).
fn metadata_get(base: &str, path: &str) -> Result<Vec<u8>, String> {
    let url = format!("{base}{path}");
    let client = gohttp::http::Client {
        transport: gohttp::http::Transport::default(),
        timeout: Some(Duration::from_secs(10)),
    };
    let mut req = gohttp::http::Request::new("GET", &url, None).map_err(|e| e.to_string())?;
    req.header.set("Metadata-Flavor", "Google");
    let mut resp = client
        .do_request(req)
        .map_err(|e| format!("failed communicating with metadata server: {e}"))?;
    if resp.status_code != 200 {
        return Err(format!(
            "metadata server returned resp with non-OK: {}",
            resp.status_code
        ));
    }
    resp.body
        .read_all()
        .map_err(|e| format!("failed reading from metadata server: {e}"))
}

/// `getZone`: the last path element of `instance/zone` ("" when it cannot be read).
pub fn get_zone(base: &str) -> String {
    match metadata_get(base, "/computeMetadata/v1/instance/zone") {
        Ok(b) => match b.iter().rposition(|&c| c == b'/') {
            Some(i) => String::from_utf8_lossy(b.get(i + 1..).unwrap_or_default()).into_owned(),
            None => String::new(),
        },
        Err(_) => String::new(),
    }
}

/// `getIPv6Capable`: the first interface has an IPv6 address.
pub fn get_ipv6_capable(base: &str) -> bool {
    metadata_get(
        base,
        "/computeMetadata/v1/instance/network-interfaces/0/ipv6s",
    )
    .is_ok_and(|b| !String::from_utf8_lossy(&b).trim().is_empty())
}

/// `newNodeConfig` as the xDS client sends it (`Node` proto, with grpc-go's user agent and
/// client features).
fn node_proto(id: &str, zone: &str, ipv6: bool) -> Enc {
    let mut n = Enc::new().bytes(1, id.as_bytes());
    if ipv6 {
        let value = Enc::new().uint(4, 1);
        let entry = Enc::new().bytes(1, IPV6_CAPABLE.as_bytes()).msg(2, &value);
        n = n.msg(3, &Enc::new().msg(1, &entry));
    }
    if !zone.is_empty() {
        n = n.msg(4, &Enc::new().bytes(2, zone.as_bytes()));
    }
    n.bytes(6, b"gRPC Go")
        .bytes(7, GRPC_VERSION.as_bytes())
        .bytes_always(10, b"envoy.lb.does_not_support_overprovisioning")
        .bytes_always(10, b"xds.config.resource-in-sotw")
}

fn rand_int() -> u64 {
    let mut b = [0u8; 8];
    use rand_core::RngCore;
    if rand_core::OsRng.try_fill_bytes(&mut b).is_err() {
        return 0;
    }
    u64::from_le_bytes(b) >> 1
}

/// grpc-go's dial target forms for the Traffic Director URI: (address to dial, authority).
fn td_address(target: &str) -> (String, String) {
    let rest = target
        .strip_prefix("dns:///")
        .or_else(|| target.strip_prefix("passthrough:///"))
        .or_else(|| {
            target
                .strip_prefix("dns://")
                .and_then(|r| r.split_once('/').map(|(_, h)| h))
        })
        .unwrap_or(target);
    let addr = if gonet::dial::split_host_port(rest).is_ok() {
        rest.to_string()
    } else {
        format!("{rest}:443")
    };
    (addr, rest.to_string())
}

/// The resolved xDS configuration of a channel.
#[derive(Debug, Clone)]
pub struct Config {
    pub node_id: String,
    pub routes: Vec<resources::Route>,
    pub clusters: BTreeMap<String, Cluster>,
    /// ClusterLoadAssignments by EDS service name.
    pub endpoints: BTreeMap<String, Vec<Locality>>,
}

/// One priority of a cluster: its leaf cluster and the endpoints (each a list of addresses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Priority {
    pub cluster: String,
    pub endpoints: Vec<Vec<String>>,
}

/// `isDirectPathCluster` (credentials/google): ALTS for clusters that are not CFE clusters.
pub fn is_direct_path_cluster(cluster: &str) -> bool {
    if cluster.is_empty() || cluster.starts_with("google_cfe_") {
        return false;
    }
    let Some(rest) = cluster.strip_prefix("xdstp://") else {
        return !cluster.starts_with("xdstp:");
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    host != C2P_AUTHORITY
        || !format!("/{path}").starts_with("/envoy.config.cluster.v3.Cluster/google_cfe_")
}

/// `FindBestMatchingVirtualHost`.
fn best_virtual_host<'a>(
    host: &str,
    vhs: &'a [resources::VirtualHost],
) -> Option<&'a resources::VirtualHost> {
    // exact > suffix > prefix > universal; longer is better within a type.
    let mut best: Option<(&resources::VirtualHost, u8, usize)> = None;
    for vh in vhs {
        for d in &vh.domains {
            let (typ, ok) = if d.is_empty() {
                return None;
            } else if d == "*" {
                (1u8, true)
            } else if let Some(s) = d.strip_prefix('*') {
                (3, host.ends_with(s))
            } else if let Some(p) = d.strip_suffix('*') {
                (2, host.starts_with(p))
            } else if d.contains('*') {
                return None;
            } else {
                (4, d == host)
            };
            if !ok {
                continue;
            }
            if let Some((_, bt, bl)) = best
                && (bt > typ || (bt == typ && bl >= d.len()))
            {
                continue;
            }
            best = Some((vh, typ, d.len()));
        }
    }
    best.map(|(v, _, _)| v)
}

impl Config {
    /// The route's cluster for an RPC (`xdsResolver`'s config selector): Err is the RPC's
    /// Unavailable text.
    pub fn route(&self, path: &str, metadata: &[(String, String)]) -> Result<String, String> {
        for r in &self.routes {
            let p_ok = match &r.path {
                PathMatch::Prefix(p) => {
                    if r.case_insensitive {
                        path.to_lowercase().starts_with(&p.to_lowercase())
                    } else {
                        path.starts_with(p.as_str())
                    }
                }
                PathMatch::Path(p) => {
                    if r.case_insensitive {
                        path.eq_ignore_ascii_case(p)
                    } else {
                        path == p
                    }
                }
                PathMatch::Regex(re) => resources::full_match(re, path),
            };
            if !p_ok {
                continue;
            }
            let h_ok = r.headers.iter().all(|h| {
                // Binary headers are not matched; content-type is "application/grpc".
                let vals: Vec<&str> = if h.name.ends_with("-bin") {
                    Vec::new()
                } else if h.name == "content-type" {
                    vec!["application/grpc"]
                } else {
                    metadata
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case(&h.name))
                        .map(|(_, v)| v.as_str())
                        .collect()
                };
                let joined = vals.join(",");
                let present = !vals.is_empty();
                let m = match &h.kind {
                    HeaderMatch::Present(want) => present == *want,
                    _ if !present => false,
                    HeaderMatch::String(sm) => sm.matches(&joined),
                    HeaderMatch::Regex(re) => resources::full_match(re, &joined),
                    HeaderMatch::Range(a, b) => {
                        joined.parse::<i64>().is_ok_and(|v| v >= *a && v < *b)
                    }
                };
                m != h.invert
            });
            if !h_ok {
                continue;
            }
            if let Some(f) = r.fraction
                && rand_int() % 1_000_000 >= u64::from(f)
            {
                continue;
            }
            return match &r.action {
                Action::Clusters(cs) => {
                    let total: u64 = cs.iter().map(|(_, w)| u64::from(*w)).sum();
                    let mut x = if total == 0 { 0 } else { rand_int() % total };
                    for (c, w) in cs {
                        if x < u64::from(*w) {
                            return Ok(c.clone());
                        }
                        x -= u64::from(*w);
                    }
                    cs.first()
                        .map(|(c, _)| c.clone())
                        .ok_or_else(|| "no cluster".to_string())
                }
                _ => Err("matched route does not have a supported route action type".into()),
            };
        }
        Err("no matching route found".into())
    }

    /// The cluster's priorities, highest first (aggregate clusters expanded depth-first, EDS
    /// priorities in order, a LOGICAL_DNS cluster as one priority).
    pub fn priorities(&self, cluster: &str) -> Result<Vec<Priority>, String> {
        let mut leaves = Vec::new();
        let mut seen = BTreeSet::new();
        self.leaves(cluster, 0, &mut seen, &mut leaves)?;
        let mut out = Vec::new();
        for leaf in leaves {
            match self.clusters.get(&leaf).map(|c| &c.kind) {
                Some(ClusterKind::LogicalDns(a)) => out.push(Priority {
                    cluster: leaf.clone(),
                    endpoints: vec![vec![a.clone()]],
                }),
                Some(ClusterKind::Eds(svc)) => {
                    let svc = if svc.is_empty() { &leaf } else { svc };
                    let locs = self.endpoints.get(svc).cloned().unwrap_or_default();
                    let max = locs.iter().map(|l| l.priority).max();
                    for p in 0..=max.unwrap_or(0) {
                        if max.is_none() {
                            break;
                        }
                        let mut eps = Vec::new();
                        for l in locs.iter().filter(|l| l.priority == p) {
                            for e in l.endpoints.iter().filter(|e| e.healthy) {
                                eps.push(e.addrs.clone());
                            }
                        }
                        out.push(Priority {
                            cluster: leaf.clone(),
                            endpoints: eps,
                        });
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    fn leaves(
        &self,
        c: &str,
        depth: usize,
        seen: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        if depth > 16 {
            return Err(format!(
                "aggregate cluster graph exceeds max depth (16) at cluster {c:?}"
            ));
        }
        if !seen.insert(c.to_string()) {
            return Ok(());
        }
        match self.clusters.get(c).map(|x| &x.kind) {
            Some(ClusterKind::Aggregate(children)) => {
                for ch in children {
                    self.leaves(ch, depth + 1, seen, out)?;
                }
                Ok(())
            }
            Some(_) => {
                out.push(c.to_string());
                Ok(())
            }
            None => Err(format!("cluster {c:?} not found")),
        }
    }
}

/// The ADS conversation state for one resource type.
#[derive(Default)]
struct TypeState {
    names: BTreeSet<String>,
    sent: Option<BTreeSet<String>>,
    version: String,
    nonce: String,
}

fn discovery_request(
    type_url: &str,
    st: &TypeState,
    node: Option<&Enc>,
    nack: Option<&str>,
) -> Enc {
    let mut r = Enc::new().bytes(1, st.version.as_bytes());
    if let Some(n) = node {
        r = r.msg(2, n);
    }
    for n in &st.names {
        r = r.bytes_always(3, n.as_bytes());
    }
    r = r
        .bytes(4, type_url.as_bytes())
        .bytes(5, st.nonce.as_bytes());
    if let Some(e) = nack {
        // google.rpc.Status{code: INVALID_ARGUMENT, message}.
        r = r.msg(6, &Enc::new().uint(1, 3).bytes(2, e.as_bytes()));
    }
    r
}

/// Resolves the plan: the c2p bootstrap and the xDS resources up to the endpoints. `token`
/// is the `authorization` value of the `google_default` channel credentials (None when
/// Application Default Credentials are not available, as grpc-go then sends none).
/// Errors are the RPCs' Unavailable texts (annotated with the node ID as grpc-go does).
pub fn resolve(
    plan: &DirectPathPlan,
    s: &Settings,
    token: Option<String>,
    deadline: Option<Instant>,
) -> Result<Config, String> {
    let (zone, ipv6) = if plan.force_xds {
        (String::new(), true)
    } else {
        (
            get_zone(&s.metadata_base),
            get_ipv6_capable(&s.metadata_base),
        )
    };
    let prefix = if plan.force_xds { "C2P-non-gcp" } else { "C2P" };
    let node_id = format!("{prefix}-{}", rand_int());
    let node = node_proto(&node_id, &zone, ipv6);
    // grpc-go's texts: errors of the resolver (Listener, RouteConfiguration, virtual host,
    // the management server) as `name resolver error: ...`, cluster ones annotated.
    let annotate = |e: String| {
        format!(
            "name resolver error: [xDS node id: {node_id}]: rpc error: code = Unavailable desc = [xDS node id: {node_id}]: {e}"
        )
    };
    let annotate_cluster = |e: String| format!("[xDS node id: {node_id}]: {e}");
    let (addr, authority) = td_address(&s.td_target);
    let host = gonet::dial::split_host_port(&addr)
        .map(|(h, _)| h)
        .unwrap_or_else(|_| addr.clone());
    let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
    let tcp = gonet::Dialer {
        timeout: left
            .map(|l| l.min(Duration::from_secs(20)))
            .or(Some(Duration::from_secs(20))),
        ..gonet::Dialer::default()
    }
    .dial("tcp", &addr)
    .map_err(|e| {
        annotate(format!(
            "xds: failed to connect to the management server {addr}: {e}"
        ))
    })?;
    // The waits for responses (watch expiry, deadline) as read timeouts on the socket (the
    // second one when the TLS handshake re-dialed).
    let timer = std::sync::Arc::new(std::sync::Mutex::new(tcp.try_clone().ok()));
    let set_rt = {
        let timer = timer.clone();
        move |d: Duration| {
            if let Ok(t) = timer.lock()
                && let Some(t) = t.as_ref()
            {
                let _ = t.set_read_timeout(Some(d.max(Duration::from_millis(1))));
            }
        }
    };
    let cfg = gohttp::tls::Config {
        server_name: host,
        root_cas: s.roots.clone(),
        next_protos: vec!["h2".into()],
        ..gohttp::tls::Config::default()
    };
    // A second connection when the server shares no cipher suite with rustls (ADR-031).
    let mut redial = |_: &gohttp::tls::HandshakeError| {
        let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let r = gonet::Dialer {
            timeout: left
                .map(|l| l.min(Duration::from_secs(20)))
                .or(Some(Duration::from_secs(20))),
            ..gonet::Dialer::default()
        }
        .dial("tcp", &addr)
        .map_err(gohttp::Error::from);
        if let (Ok(t), Ok(mut slot)) = (&r, timer.lock()) {
            *slot = t.try_clone().ok();
        }
        Some(r.map(gohttp::tls::TcpConn::new))
    };
    let tls = gohttp::tls::client_redial(gohttp::tls::TcpConn::new(tcp), &cfg, None, &mut redial)
        .map_err(|h| {
        let t = match h.error {
            gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
        };
        annotate(format!(
            "xds: failed to connect to the management server {addr}: transport: authentication handshake failed: {t}"
        ))
    })?;
    let mut ch = Channel::new(tls, &authority, true).map_err(annotate)?;
    let md: Vec<(String, String)> = token
        .map(|t| vec![("authorization".into(), t)])
        .unwrap_or_default();
    ch.start(ADS, &md).map_err(annotate)?;
    ads(&mut ch, plan, &node, deadline, &set_rt)
        .map_err(|(resolver, e)| {
            if resolver {
                annotate(e)
            } else {
                annotate_cluster(e)
            }
        })
        .map(|mut c| {
            c.node_id = node_id.clone();
            c
        })
}

fn ads<S: std::io::Read + std::io::Write>(
    ch: &mut Channel<S>,
    plan: &DirectPathPlan,
    node: &Enc,
    deadline: Option<Instant>,
    set_rt: &dyn Fn(Duration),
) -> Result<Config, (bool, String)> {
    use resources::{CLUSTER, ENDPOINTS, LISTENER, ROUTE};
    let lds_name = listener_name(&plan.target);
    let mut st: BTreeMap<&'static str, TypeState> = BTreeMap::new();
    st.entry(LISTENER)
        .or_default()
        .names
        .insert(lds_name.clone());
    let mut listener: Option<Listener> = None;
    let mut routes: BTreeMap<String, RouteConfig> = BTreeMap::new();
    let mut clusters: BTreeMap<String, Cluster> = BTreeMap::new();
    let mut endpoints: BTreeMap<String, Vec<Locality>> = BTreeMap::new();
    let mut first = true;
    let mut expiry = Instant::now() + WATCH_EXPIRY;
    loop {
        // Requests for types whose watched names changed.
        for t in [LISTENER, ROUTE, CLUSTER, ENDPOINTS] {
            let Some(s) = st.get_mut(t) else { continue };
            if s.sent.as_ref() != Some(&s.names) {
                let req = discovery_request(t, s, first.then_some(node), None);
                first = false;
                ch.send(&req.0).map_err(|e| (true, e))?;
                s.sent = Some(s.names.clone());
                expiry = Instant::now() + WATCH_EXPIRY;
            }
        }
        // Complete?
        let rc = match &listener {
            Some(l) => match (&l.inline, &l.route_config_name) {
                (Some(i), _) => Some(i.clone()),
                (None, Some(n)) => routes.get(n).cloned(),
                _ => None,
            },
            None => None,
        };
        if let Some(rc) = &rc {
            let vh = best_virtual_host(&plan.authority, &rc.virtual_hosts).ok_or_else(|| {
                (
                    true,
                    format!("could not find VirtualHost for {:?}", plan.authority),
                )
            })?;
            // Watch every cluster the routes name, and their children.
            let mut want: BTreeSet<String> = BTreeSet::new();
            for r in &vh.routes {
                if let Action::Clusters(cs) = &r.action {
                    want.extend(cs.iter().map(|(c, _)| c.clone()));
                }
            }
            let mut stack: Vec<String> = want.iter().cloned().collect();
            let mut eds_want = BTreeSet::new();
            let mut missing = false;
            while let Some(c) = stack.pop() {
                match clusters.get(&c).map(|x| &x.kind) {
                    Some(ClusterKind::Aggregate(chs)) => {
                        for x in chs {
                            if want.insert(x.clone()) {
                                stack.push(x.clone());
                            }
                        }
                    }
                    Some(ClusterKind::Eds(svc)) => {
                        let n = if svc.is_empty() {
                            c.clone()
                        } else {
                            svc.clone()
                        };
                        if !endpoints.contains_key(&n) {
                            missing = true;
                        }
                        eds_want.insert(n);
                    }
                    Some(ClusterKind::LogicalDns(_)) => {}
                    None => missing = true,
                }
            }
            st.entry(CLUSTER).or_default().names = want.clone();
            if !eds_want.is_empty() {
                st.entry(ENDPOINTS).or_default().names = eds_want;
            }
            let pending = st.values().any(|s| s.sent.as_ref() != Some(&s.names));
            if !missing && !pending {
                return Ok(Config {
                    node_id: String::new(),
                    routes: vh.routes.clone(),
                    clusters,
                    endpoints,
                });
            }
            if pending {
                continue;
            }
        } else if let Some(l) = &listener
            && let Some(n) = &l.route_config_name
        {
            let s = st.entry(ROUTE).or_default();
            if !s.names.contains(n) {
                s.names = [n.clone()].into_iter().collect();
                continue;
            }
        }
        // Wait for the next response (the watch expiry timer, the RPC deadline).
        let now = Instant::now();
        if deadline.is_some_and(|d| now >= d) {
            return Err((true, "context deadline exceeded".into()));
        }
        if now >= expiry {
            let (t, n) = missing_resource(&st, &listener, &routes, &clusters, &endpoints);
            let resolver = matches!(t, "ListenerResource" | "RouteConfigResource");
            return Err((
                resolver,
                format!("xds: resource {n:?} of type {t:?} does not exist"),
            ));
        }
        let mut wait = expiry.saturating_duration_since(now);
        if let Some(d) = deadline {
            wait = wait.min(d.saturating_duration_since(now));
        }
        set_rt(wait);
        let resp = match ch.recv() {
            Ok(r) => r,
            Err(e) => {
                let now = Instant::now();
                if deadline.is_some_and(|d| now >= d) {
                    return Err((true, "context deadline exceeded".into()));
                }
                if now >= expiry {
                    continue;
                }
                return Err((true, e));
            }
        };
        let m = Msg::parse(&resp).map_err(|e| (true, e))?;
        let type_url = m.string(4);
        let version = m.string(1);
        let nonce = m.string(5);
        let mut errors: Vec<String> = Vec::new();
        for raw in m.all_bytes(2) {
            let a = match resources::any(raw).and_then(resources::unwrap) {
                Ok(a) => a,
                Err(e) => {
                    errors.push(format!("failed to unwrap resource: {e}"));
                    continue;
                }
            };
            if a.type_url != type_url {
                errors.push(format!("unexpected resource type: {:?} ", a.type_url));
                continue;
            }
            let watched = |n: &str| {
                st.get(type_url.as_str())
                    .is_some_and(|s| s.names.contains(n))
            };
            match type_url.as_str() {
                LISTENER => match resources::listener(&a.value) {
                    Ok((n, l)) if n == lds_name => listener = Some(l),
                    Ok(_) => {}
                    Err((n, e)) if n == lds_name || n.is_empty() => errors.push(e),
                    Err(_) => {}
                },
                ROUTE => match resources::route_config(&a.value) {
                    Ok((n, r)) => {
                        if watched(&n) {
                            routes.insert(n, r);
                        }
                    }
                    Err((n, e)) if watched(&n) || n.is_empty() => errors.push(e),
                    Err(_) => {}
                },
                CLUSTER => match resources::cluster(&a.value) {
                    Ok((n, c)) => {
                        if watched(&n) {
                            clusters.insert(n, c);
                        }
                    }
                    Err((n, e)) if watched(&n) || n.is_empty() => errors.push(e),
                    Err(_) => {}
                },
                ENDPOINTS => match resources::endpoints(&a.value) {
                    Ok((n, e)) => {
                        if watched(&n) {
                            endpoints.insert(n, e);
                        }
                    }
                    Err((n, e)) if watched(&n) || n.is_empty() => errors.push(e),
                    Err(_) => {}
                },
                _ => {}
            }
        }
        let key = [LISTENER, ROUTE, CLUSTER, ENDPOINTS]
            .into_iter()
            .find(|t| *t == type_url);
        if let Some(t) = key {
            let s = st.entry(t).or_default();
            s.nonce = nonce;
            if errors.is_empty() {
                s.version = version;
                let ack = discovery_request(t, s, None, None);
                ch.send(&ack.0).map_err(|e| (true, e))?;
            } else {
                let e = errors.join("; ");
                let nack = discovery_request(t, s, None, Some(&e));
                let _ = ch.send(&nack.0);
                return Err((t == LISTENER || t == ROUTE, e));
            }
        }
    }
}

fn missing_resource(
    st: &BTreeMap<&'static str, TypeState>,
    listener: &Option<Listener>,
    routes: &BTreeMap<String, RouteConfig>,
    clusters: &BTreeMap<String, Cluster>,
    endpoints: &BTreeMap<String, Vec<Locality>>,
) -> (&'static str, String) {
    use resources::{CLUSTER, ENDPOINTS, LISTENER, ROUTE};
    let first_missing = |t: &'static str, have: &dyn Fn(&str) -> bool| {
        st.get(t)
            .and_then(|s| s.names.iter().find(|n| !have(n)).cloned())
    };
    if listener.is_none() {
        return (
            "ListenerResource",
            first_missing(LISTENER, &|_| false).unwrap_or_default(),
        );
    }
    if let Some(n) = first_missing(ROUTE, &|n| routes.contains_key(n)) {
        return ("RouteConfigResource", n);
    }
    if let Some(n) = first_missing(CLUSTER, &|n| clusters.contains_key(n)) {
        return ("ClusterResource", n);
    }
    (
        "EndpointsResource",
        first_missing(ENDPOINTS, &|n| endpoints.contains_key(n)).unwrap_or_default(),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn names_as_go() {
        assert_eq!(
            listener_name("spanner.googleapis.com"),
            "xdstp://traffic-director-c2p.xds.googleapis.com/envoy.config.listener.v3.Listener/spanner.googleapis.com"
        );
        assert_eq!(percent_encode("a b/c?d"), "a%20b/c%3Fd");
        assert_eq!(
            td_address("dns:///directpath-pa.googleapis.com"),
            (
                "directpath-pa.googleapis.com:443".into(),
                "directpath-pa.googleapis.com".into()
            )
        );
        assert_eq!(
            td_address("dns:///127.0.0.1:9"),
            ("127.0.0.1:9".into(), "127.0.0.1:9".into())
        );
    }

    #[test]
    fn direct_path_clusters_as_go() {
        assert!(is_direct_path_cluster("cluster1"));
        assert!(!is_direct_path_cluster("google_cfe_x"));
        assert!(!is_direct_path_cluster(""));
        assert!(!is_direct_path_cluster(
            "xdstp://traffic-director-c2p.xds.googleapis.com/envoy.config.cluster.v3.Cluster/google_cfe_spanner"
        ));
        assert!(is_direct_path_cluster(
            "xdstp://traffic-director-c2p.xds.googleapis.com/envoy.config.cluster.v3.Cluster/spanner_dp"
        ));
        assert!(is_direct_path_cluster(
            "xdstp://other/envoy.config.cluster.v3.Cluster/google_cfe_spanner"
        ));
    }

    #[test]
    fn virtual_host_choice_as_go() {
        let vh = |d: &[&str]| resources::VirtualHost {
            domains: d.iter().map(|s| (*s).to_string()).collect(),
            routes: Vec::new(),
        };
        let vhs = vec![
            vh(&["*"]),
            vh(&["*.googleapis.com"]),
            vh(&["spanner.googleapis.com"]),
        ];
        let b = best_virtual_host("spanner.googleapis.com", &vhs).unwrap();
        assert_eq!(b.domains[0], "spanner.googleapis.com");
        let b = best_virtual_host("x.googleapis.com", &vhs).unwrap();
        assert_eq!(b.domains[0], "*.googleapis.com");
        assert!(best_virtual_host("x", &[vh(&["a*b"])]).is_none());
    }

    #[test]
    fn node_proto_fields() {
        let n = node_proto("C2P-1", "us-east1-b", true);
        let m = Msg::parse(&n.0).unwrap();
        assert_eq!(m.string(1), "C2P-1");
        assert_eq!(m.string(6), "gRPC Go");
        assert_eq!(m.all_bytes(10).len(), 2);
        let loc = Msg::parse(m.bytes(4).unwrap()).unwrap();
        assert_eq!(loc.string(2), "us-east1-b");
    }
}
