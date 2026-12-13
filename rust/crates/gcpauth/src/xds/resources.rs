//! The xDS resources the c2p resolver reads (Listener, RouteConfiguration, Cluster,
//! ClusterLoadAssignment), decoded from their protobuf with grpc-go v1.84.0's validations
//! (`internal/xds/xdsclient/xdsresource/unmarshal_*.go`) for the fields a gRPC client uses.

use crate::pb::{Msg, Val};

pub const LISTENER: &str = "type.googleapis.com/envoy.config.listener.v3.Listener";
pub const ROUTE: &str = "type.googleapis.com/envoy.config.route.v3.RouteConfiguration";
pub const CLUSTER: &str = "type.googleapis.com/envoy.config.cluster.v3.Cluster";
pub const ENDPOINTS: &str = "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment";
const RESOURCE_WRAPPER: &str = "type.googleapis.com/envoy.service.discovery.v3.Resource";
const HCM: &str = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
const ROUTER: &str = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";
const AGGREGATE: &str = "envoy.clusters.aggregate";

/// A decoded `google.protobuf.Any`.
#[derive(Debug, Clone)]
pub struct Any {
    pub type_url: String,
    pub value: Vec<u8>,
}

pub fn any(b: &[u8]) -> Result<Any, String> {
    let m = Msg::parse(b)?;
    Ok(Any {
        type_url: m.string(1),
        value: m.bytes(2).unwrap_or_default().to_vec(),
    })
}

/// `UnwrapResource`: an `envoy.service.discovery.v3.Resource` wrapper gives its inner `Any`.
pub fn unwrap(a: Any) -> Result<Any, String> {
    if a.type_url != RESOURCE_WRAPPER {
        return Ok(a);
    }
    let m = Msg::parse(&a.value)?;
    any(m.bytes(2).unwrap_or_default())
}

fn sub<'a>(m: &Msg<'a>, f: u32) -> Option<Msg<'a>> {
    m.bytes(f).and_then(|b| Msg::parse(b).ok())
}

fn all_sub<'a>(m: &Msg<'a>, f: u32) -> Result<Vec<Msg<'a>>, String> {
    m.all_bytes(f).into_iter().map(Msg::parse).collect()
}

/// A `google.protobuf.UInt32Value` field: None when absent.
fn wrapped_u32(m: &Msg<'_>, f: u32) -> Option<u32> {
    m.bytes(f)
        .map(|b| Msg::parse(b).map(|w| w.uint(1) as u32).unwrap_or(0))
}

/// `ListenerUpdate.APIListener` (client side).
#[derive(Debug, Clone)]
pub struct Listener {
    /// RDS name, or the inline route configuration.
    pub route_config_name: Option<String>,
    pub inline: Option<RouteConfig>,
}

/// `processClientSideListener`.
pub fn listener(b: &[u8]) -> Result<(String, Listener), (String, String)> {
    let m =
        Msg::parse(b).map_err(|e| (String::new(), format!("failed to unmarshal resource: {e}")))?;
    let name = m.string(1);
    if name.is_empty() {
        return Err((name, "empty resource name in listener resource".into()));
    }
    let r = (|| {
        let Some(api) = sub(&m, 19) else {
            // A server-side listener: grpc-go's client rejects it for a client watch.
            return Err(format!(
                "client-side listener resource {name:?} does not contain API listener configuration"
            ));
        };
        let a = any(api.bytes(1).unwrap_or_default())?;
        if a.type_url != HCM {
            return Err(format!(
                "unexpected http connection manager resource type: {:?}",
                a.type_url
            ));
        }
        let hcm =
            Msg::parse(&a.value).map_err(|e| format!("failed to unmarshal api_listener: {e}"))?;
        if hcm.uint(19) != 0 {
            return Err("xff_num_trusted_hops must be unset or zero".into());
        }
        if hcm.has(46) {
            return Err("original_ip_detection_extensions must be empty".into());
        }
        let out = if let Some(rds) = sub(&hcm, 3) {
            let cs = sub(&rds, 1);
            if !cs.as_ref().is_some_and(|c| c.has(3) || c.has(5)) {
                return Err("LDS's RDS configSource is not ADS or Self".into());
            }
            let n = rds.string(2);
            if n.is_empty() {
                return Err("empty route_config_name".into());
            }
            Listener {
                route_config_name: Some(n),
                inline: None,
            }
        } else if let Some(rc) = hcm.bytes(4) {
            let rc = route_config_body(rc)
                .map_err(|e| format!("failed to parse inline RDS resp: {e}"))?;
            Listener {
                route_config_name: None,
                inline: Some(rc),
            }
        } else if hcm.has(31) {
            return Err("unsupported type for RouteSpecifier".into());
        } else {
            return Err("no RouteSpecifier".into());
        };
        http_filters(&hcm)?;
        Ok(out)
    })();
    r.map(|l| (name.clone(), l)).map_err(|e| (name, e))
}

/// `processHTTPFilters` (client side): the router must be last; other filters this client does
/// not run are accepted only when optional.
fn http_filters(hcm: &Msg<'_>) -> Result<(), String> {
    let filters = all_sub(hcm, 5)?;
    let mut seen = std::collections::HashSet::new();
    let n = filters.len();
    for (i, f) in filters.iter().enumerate() {
        let name = f.string(1);
        if !seen.insert(name.clone()) {
            return Err(format!("multiple HTTP filters with same name {name:?}"));
        }
        let Some(tc) = f.bytes(4) else {
            return Err(format!("no filter config specified for filter {name:?}"));
        };
        let a = any(tc)?;
        let optional = f.uint(6) != 0;
        if a.type_url == ROUTER {
            if i != n - 1 {
                return Err(format!(
                    "http filter {name:?} is a terminal filter but it is not last in the filter chain"
                ));
            }
            continue;
        }
        if optional {
            continue;
        }
        return Err(format!(
            "no filter implementation found for {:?}",
            a.type_url
        ));
    }
    if n == 0 {
        return Err("http filters list is empty".into());
    }
    Ok(())
}

/// A string matcher (`matcher.StringMatcher`).
#[derive(Debug, Clone)]
pub enum StringMatch {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(regex::Regex),
}

#[derive(Debug, Clone)]
pub struct StringMatcher {
    pub kind: StringMatch,
    pub ignore_case: bool,
}

impl StringMatcher {
    pub fn matches(&self, v: &str) -> bool {
        let (v, low) = if self.ignore_case {
            (v.to_lowercase(), true)
        } else {
            (v.to_string(), false)
        };
        let p = |s: &str| if low { s.to_lowercase() } else { s.to_string() };
        match &self.kind {
            StringMatch::Exact(s) => v == p(s),
            StringMatch::Prefix(s) => v.starts_with(&p(s)),
            StringMatch::Suffix(s) => v.ends_with(&p(s)),
            StringMatch::Contains(s) => v.contains(&p(s)),
            StringMatch::Regex(r) => full_match(r, &v),
        }
    }
}

/// RE2 full match (grpc-go `grpcutil.FullMatchWithRegex`).
pub fn full_match(r: &regex::Regex, v: &str) -> bool {
    r.find(v)
        .is_some_and(|m| m.start() == 0 && m.end() == v.len())
}

fn compile(re: &str) -> Option<regex::Regex> {
    regex::Regex::new(re).ok()
}

fn string_matcher(m: &Msg<'_>) -> Result<StringMatcher, String> {
    let ic = m.uint(6) != 0;
    let kind = if let Some(Val::Bytes(b)) = field(m, 1) {
        StringMatch::Exact(String::from_utf8_lossy(b).into_owned())
    } else if let Some(Val::Bytes(b)) = field(m, 2) {
        StringMatch::Prefix(String::from_utf8_lossy(b).into_owned())
    } else if let Some(Val::Bytes(b)) = field(m, 3) {
        StringMatch::Suffix(String::from_utf8_lossy(b).into_owned())
    } else if let Some(r) = sub(m, 5) {
        let re = r.string(2);
        StringMatch::Regex(
            compile(&re).ok_or_else(|| format!("safe_regex matcher {re:?} is invalid"))?,
        )
    } else if let Some(Val::Bytes(b)) = field(m, 7) {
        StringMatch::Contains(String::from_utf8_lossy(b).into_owned())
    } else {
        return Err("illegal string matcher".into());
    };
    if ic && matches!(kind, StringMatch::Regex(_)) {
        return Err("ignore_case set with a safe_regex matcher".into());
    }
    Ok(StringMatcher {
        kind,
        ignore_case: ic,
    })
}

fn field<'a>(m: &Msg<'a>, f: u32) -> Option<Val<'a>> {
    m.0.iter()
        .rev()
        .find(|(n, _)| *n == f)
        .map(|(_, v)| v.clone())
}

#[derive(Debug, Clone)]
pub enum HeaderMatch {
    String(StringMatcher),
    Regex(regex::Regex),
    Range(i64, i64),
    Present(bool),
}

#[derive(Debug, Clone)]
pub struct HeaderMatcher {
    pub name: String,
    pub kind: HeaderMatch,
    pub invert: bool,
}

#[derive(Debug, Clone)]
pub enum PathMatch {
    Prefix(String),
    Path(String),
    Regex(regex::Regex),
}

#[derive(Debug, Clone)]
pub enum Action {
    /// (cluster, weight).
    Clusters(Vec<(String, u32)>),
    NonForwarding,
    Unsupported,
}

#[derive(Debug, Clone)]
pub struct Route {
    pub path: PathMatch,
    pub case_insensitive: bool,
    pub headers: Vec<HeaderMatcher>,
    /// Per million.
    pub fraction: Option<u32>,
    pub action: Action,
}

#[derive(Debug, Clone)]
pub struct VirtualHost {
    pub domains: Vec<String>,
    pub routes: Vec<Route>,
}

#[derive(Debug, Clone)]
pub struct RouteConfig {
    pub virtual_hosts: Vec<VirtualHost>,
}

/// `unmarshalRouteConfigResource`.
pub fn route_config(b: &[u8]) -> Result<(String, RouteConfig), (String, String)> {
    let m =
        Msg::parse(b).map_err(|e| (String::new(), format!("failed to unmarshal resource: {e}")))?;
    let name = m.string(1);
    if name.is_empty() {
        return Err((name, "empty resource name in route config resource".into()));
    }
    route_config_body(b)
        .map(|r| (name.clone(), r))
        .map_err(|e| (name, e))
}

fn route_config_body(b: &[u8]) -> Result<RouteConfig, String> {
    let m = Msg::parse(b)?;
    // Cluster specifier plugins (RLS): non-optional ones this client cannot run.
    for csp in all_sub(&m, 12)? {
        let ext = sub(&csp, 1);
        let optional = csp.uint(2) != 0;
        if !optional {
            let n = ext.as_ref().map(|e| e.string(1)).unwrap_or_default();
            let t = ext
                .as_ref()
                .and_then(|e| e.bytes(2))
                .and_then(|a| any(a).ok())
                .map(|a| a.type_url)
                .unwrap_or_default();
            return Err(format!(
                "received route is invalid: cluster specifier {n:?} of type {t:?} was not found"
            ));
        }
    }
    let mut vhs = Vec::new();
    for vh in all_sub(&m, 2)? {
        let domains = vh
            .all_bytes(2)
            .into_iter()
            .map(|d| String::from_utf8_lossy(d).into_owned())
            .collect();
        let routes = routes(&vh).map_err(|e| format!("received route is invalid: {e}"))?;
        vhs.push(VirtualHost { domains, routes });
    }
    Ok(RouteConfig { virtual_hosts: vhs })
}

fn routes(vh: &Msg<'_>) -> Result<Vec<Route>, String> {
    let mut out = Vec::new();
    for r in all_sub(vh, 3)? {
        let Some(mt) = sub(&r, 1) else {
            return Err("route doesn't have a match".into());
        };
        if mt.has(7) {
            // Routes with query parameter matchers are ignored.
            continue;
        }
        let path = if let Some(Val::Bytes(p)) = field(&mt, 1) {
            PathMatch::Prefix(String::from_utf8_lossy(p).into_owned())
        } else if let Some(Val::Bytes(p)) = field(&mt, 2) {
            PathMatch::Path(String::from_utf8_lossy(p).into_owned())
        } else if let Some(re) = sub(&mt, 10) {
            let s = re.string(2);
            PathMatch::Regex(
                compile(&s).ok_or_else(|| format!("route contains an invalid regex {s:?}"))?,
            )
        } else if mt.has(12) || mt.has(14) {
            return Err("route has an unrecognized path specifier".into());
        } else {
            return Err("route doesn't have a path specifier".into());
        };
        let case_insensitive = mt
            .bytes(4)
            .is_some_and(|b| Msg::parse(b).map(|w| w.uint(1) == 0).unwrap_or(true));
        let mut headers = Vec::new();
        for h in all_sub(&mt, 6)? {
            let kind = if let Some(Val::Bytes(v)) = field(&h, 4) {
                HeaderMatch::String(StringMatcher {
                    kind: StringMatch::Exact(String::from_utf8_lossy(v).into_owned()),
                    ignore_case: false,
                })
            } else if let Some(re) = sub(&h, 11) {
                let s = re.string(2);
                HeaderMatch::Regex(
                    compile(&s).ok_or_else(|| format!("route contains an invalid regex {s:?}"))?,
                )
            } else if let Some(rg) = sub(&h, 6) {
                HeaderMatch::Range(rg.uint(1) as i64, rg.uint(2) as i64)
            } else if let Some(Val::Varint(v)) = field(&h, 7) {
                HeaderMatch::Present(v != 0)
            } else if let Some(Val::Bytes(v)) = field(&h, 9) {
                HeaderMatch::String(StringMatcher {
                    kind: StringMatch::Prefix(String::from_utf8_lossy(v).into_owned()),
                    ignore_case: false,
                })
            } else if let Some(Val::Bytes(v)) = field(&h, 10) {
                HeaderMatch::String(StringMatcher {
                    kind: StringMatch::Suffix(String::from_utf8_lossy(v).into_owned()),
                    ignore_case: false,
                })
            } else if let Some(Val::Bytes(v)) = field(&h, 12) {
                HeaderMatch::String(StringMatcher {
                    kind: StringMatch::Contains(String::from_utf8_lossy(v).into_owned()),
                    ignore_case: false,
                })
            } else if let Some(sm) = sub(&h, 13) {
                HeaderMatch::String(
                    string_matcher(&sm)
                        .map_err(|e| format!("route has an invalid header matcher: {e}"))?,
                )
            } else {
                return Err("route has an unrecognized header matcher".into());
            };
            headers.push(HeaderMatcher {
                name: h.string(1),
                kind,
                invert: h.uint(8) != 0,
            });
        }
        let fraction = sub(&mt, 9).map(|rf| {
            let d = sub(&rf, 1);
            let n = d.as_ref().map(|d| d.uint(1)).unwrap_or(0) as u32;
            match d.as_ref().map(|d| d.uint(2)).unwrap_or(0) {
                0 => n.saturating_mul(10_000),
                1 => n.saturating_mul(100),
                _ => n,
            }
        });
        let action = if let Some(ra) = sub(&r, 2) {
            if let Some(Val::Bytes(c)) = field(&ra, 1) {
                Action::Clusters(vec![(String::from_utf8_lossy(c).into_owned(), 1)])
            } else if let Some(wc) = sub(&ra, 3) {
                let mut cs = Vec::new();
                let mut total: u64 = 0;
                for c in all_sub(&wc, 1)? {
                    let w = wrapped_u32(&c, 2).unwrap_or(0);
                    if w == 0 {
                        continue;
                    }
                    total += u64::from(w);
                    if total > u64::from(u32::MAX) {
                        return Err("xds: total weight of clusters exceeds MaxUint32".into());
                    }
                    cs.push((c.string(1), w));
                }
                if total == 0 {
                    return Err("route has no valid cluster in WeightedCluster action".into());
                }
                Action::Clusters(cs)
            } else if ra.has(37) {
                // Plugins are optional here (non-optional ones were refused above): ignored.
                continue;
            } else {
                // Unknown cluster specifier (cluster_header, inline plugin): route ignored.
                continue;
            }
        } else if r.has(18) {
            Action::NonForwarding
        } else {
            Action::Unsupported
        };
        out.push(Route {
            path,
            case_insensitive,
            headers,
            fraction,
            action,
        });
    }
    Ok(out)
}

/// What a cluster is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterKind {
    /// EDS service name ("" = the cluster name).
    Eds(String),
    /// `host:port`.
    LogicalDns(String),
    /// Prioritized child cluster names.
    Aggregate(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    pub kind: ClusterKind,
}

/// `validateClusterAndConstructClusterUpdate` (the parts that decide the cluster's shape and
/// the configurations this client refuses).
pub fn cluster(b: &[u8]) -> Result<(String, Cluster), (String, String)> {
    let m =
        Msg::parse(b).map_err(|e| (String::new(), format!("failed to unmarshal resource: {e}")))?;
    let name = m.string(1);
    if name.is_empty() {
        return Err((name, "empty resource name in Cluster resource".into()));
    }
    let r = (|| -> Result<Cluster, String> {
        match m.uint(6) {
            0 | 1 => {}
            2 => {
                if let Some(rh) = sub(&m, 23)
                    && rh.uint(3) != 0
                {
                    return Err("unsupported ring_hash hash function".into());
                }
            }
            p => {
                return Err(format!(
                    "unexpected lbPolicy {} in response",
                    lb_policy_name(p)
                ));
            }
        }
        if let Some(lc) = sub(&m, 41) {
            load_balancing_policy(&lc)?;
        }
        if m.has(24) {
            // UpstreamTlsContext needs certificate providers, which the c2p bootstrap has none of.
            return Err("xds: certificate_providers config missing in bootstrap file".into());
        }
        if let Some(lrs) = sub(&m, 42)
            && !lrs.has(5)
        {
            return Err("unsupported config_source_specifier in lrs_server field".into());
        }
        let ty = match field(&m, 2) {
            Some(Val::Varint(t)) => Some(t),
            _ => None,
        };
        if let Some(ct) = sub(&m, 38)
            && ct.string(1) == AGGREGATE
        {
            let tc = ct
                .bytes(2)
                .map(any)
                .transpose()?
                .map(|a| a.value)
                .unwrap_or_default();
            let cc = Msg::parse(&tc).map_err(|e| format!("failed to unmarshal resource: {e}"))?;
            let children: Vec<String> = cc
                .all_bytes(1)
                .into_iter()
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect();
            if children.is_empty() {
                return Err("xds: aggregate cluster has empty clusters field in response".into());
            }
            return Ok(Cluster {
                kind: ClusterKind::Aggregate(children),
            });
        }
        match ty.unwrap_or(0) {
            3 => {
                let eds = sub(&m, 3);
                let cs = eds.as_ref().and_then(|e| sub(e, 1));
                if !cs.as_ref().is_some_and(|c| c.has(3) || c.has(5)) {
                    return Err("CDS's EDS config source is not ADS or Self".into());
                }
                let svc = eds.as_ref().map(|e| e.string(2)).unwrap_or_default();
                if name.starts_with("xdstp:") && svc.is_empty() {
                    return Err(
                        "CDS's EDS service name is not set with a new-style cluster name".into(),
                    );
                }
                Ok(Cluster {
                    kind: ClusterKind::Eds(svc),
                })
            }
            2 => Ok(Cluster {
                kind: ClusterKind::LogicalDns(dns_host_name(&m)?),
            }),
            t => Err(format!(
                "unsupported cluster type ({}, <nil>) in response",
                discovery_type(t)
            )),
        }
    })();
    r.map(|c| (name.clone(), c)).map_err(|e| (name, e))
}

fn lb_policy_name(p: u64) -> String {
    match p {
        3 => "RANDOM".into(),
        5 => "MAGLEV".into(),
        6 => "CLUSTER_PROVIDED".into(),
        7 => "LOAD_BALANCING_POLICY_CONFIG".into(),
        n => n.to_string(),
    }
}

fn discovery_type(t: u64) -> String {
    match t {
        0 => "STATIC".into(),
        1 => "STRICT_DNS".into(),
        4 => "ORIGINAL_DST".into(),
        n => n.to_string(),
    }
}

/// `xdslbregistry.ConvertToServiceConfig`: the first policy this client implements.
fn load_balancing_policy(lc: &Msg<'_>) -> Result<(), String> {
    const KNOWN: [&str; 7] = [
        "type.googleapis.com/envoy.extensions.load_balancing_policies.round_robin.v3.RoundRobin",
        "type.googleapis.com/envoy.extensions.load_balancing_policies.ring_hash.v3.RingHash",
        "type.googleapis.com/envoy.extensions.load_balancing_policies.wrr_locality.v3.WrrLocality",
        "type.googleapis.com/envoy.extensions.load_balancing_policies.client_side_weighted_round_robin.v3.ClientSideWeightedRoundRobin",
        "type.googleapis.com/envoy.extensions.load_balancing_policies.pick_first.v3.PickFirst",
        "type.googleapis.com/envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest",
        "type.googleapis.com/xds.type.v3.TypedStruct",
    ];
    for p in all_sub(lc, 1)? {
        let t = sub(&p, 4)
            .and_then(|e| e.bytes(2).map(<[u8]>::to_vec))
            .and_then(|a| any(&a).ok())
            .map(|a| a.type_url)
            .unwrap_or_default();
        if KNOWN.contains(&t.as_str()) {
            return Ok(());
        }
    }
    Err("no supported policy found in policy list".into())
}

fn dns_host_name(m: &Msg<'_>) -> Result<String, String> {
    let Some(la) = sub(m, 33) else {
        return Err("load_assignment not present for LOGICAL_DNS cluster".into());
    };
    let locs = all_sub(&la, 2)?;
    let [loc] = locs.as_slice() else {
        return Err(
            "load_assignment for LOGICAL_DNS cluster must have exactly one locality".into(),
        );
    };
    let eps = all_sub(loc, 2)?;
    let [ep] = eps.as_slice() else {
        return Err("locality for LOGICAL_DNS cluster must have exactly one endpoint".into());
    };
    let Some(e) = sub(ep, 1) else {
        return Err("endpoint for LOGICAL_DNS cluster not set".into());
    };
    let Some(sa) = sub(&e, 1).and_then(|a| sub(&a, 1)) else {
        return Err("socket address for endpoint for LOGICAL_DNS cluster not set".into());
    };
    if !sa.string(5).is_empty() {
        return Err(format!(
            "socket address for endpoint for LOGICAL_DNS cluster not set has unexpected custom resolver name: {}",
            sa.string(5)
        ));
    }
    let host = sa.string(2);
    if host.is_empty() {
        return Err("host for endpoint for LOGICAL_DNS cluster not set".into());
    }
    let port = sa.uint(3);
    if port == 0 {
        return Err("port for endpoint for LOGICAL_DNS cluster not set".into());
    }
    Ok(join_host_port(&host, port))
}

/// `net.JoinHostPort`.
pub fn join_host_port(h: &str, p: u64) -> String {
    if h.contains(':') {
        format!("[{h}]:{p}")
    } else {
        format!("{h}:{p}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The address and its additional addresses (`host:port`).
    pub addrs: Vec<String>,
    pub healthy: bool,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locality {
    pub id: String,
    pub weight: u32,
    pub priority: u32,
    pub endpoints: Vec<Endpoint>,
}

/// `parseEDSRespProto`.
pub fn endpoints(b: &[u8]) -> Result<(String, Vec<Locality>), (String, String)> {
    let m =
        Msg::parse(b).map_err(|e| (String::new(), format!("failed to unmarshal resource: {e}")))?;
    let name = m.string(1);
    if name.is_empty() {
        return Err((name, "empty resource name in endpoints resource".into()));
    }
    let r = (|| -> Result<Vec<Locality>, String> {
        if let Some(p) = sub(&m, 4) {
            for d in all_sub(&p, 2)? {
                let den = sub(&d, 2).map(|f| f.uint(2)).unwrap_or(0);
                if den > 2 {
                    return Err(format!(
                        "EDS response contains a drop policy with unsupported denominator: {den}"
                    ));
                }
            }
        }
        let mut out = Vec::new();
        let mut seen_loc = std::collections::HashSet::new();
        let mut seen_addr = std::collections::HashSet::new();
        let mut sums: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
        for l in all_sub(&m, 2)? {
            let Some(lid) = sub(&l, 1) else {
                return Err("EDS response contains a locality without ID".into());
            };
            let weight = wrapped_u32(&l, 3).unwrap_or(0);
            if weight == 0 {
                continue;
            }
            let priority = l.uint(5) as u32;
            let s = sums.entry(priority).or_default();
            *s += u64::from(weight);
            if *s > u64::from(u32::MAX) {
                return Err(format!(
                    "sum of weights of localities at the same priority {priority} exceeded maximal value"
                ));
            }
            let id = format!(
                "{{region={:?}, zone={:?}, sub_zone={:?}}}",
                lid.string(1),
                lid.string(2),
                lid.string(3)
            );
            if !seen_loc.insert((priority, id.clone())) {
                return Err(format!(
                    "duplicate locality {id} with the same priority {priority}"
                ));
            }
            let mut eps = Vec::new();
            let mut total: u64 = 0;
            for e in all_sub(&l, 2)? {
                let w = match wrapped_u32(&e, 4) {
                    Some(0) => {
                        return Err("EDS response contains an endpoint with zero weight".into());
                    }
                    Some(w) => w,
                    None => 1,
                };
                total += u64::from(w);
                if total > u64::from(u32::MAX) {
                    return Err(format!(
                        "sum of weights of endpoints in the same locality exceeds maximum value {}",
                        u32::MAX
                    ));
                }
                let ep = sub(&e, 1);
                let addr_of = |a: Option<Msg<'_>>| {
                    let sa = a.and_then(|a| sub(&a, 1));
                    join_host_port(
                        &sa.as_ref().map(|s| s.string(2)).unwrap_or_default(),
                        sa.as_ref().map(|s| s.uint(3)).unwrap_or(0),
                    )
                };
                let mut addrs = vec![addr_of(ep.as_ref().and_then(|e| sub(e, 1)))];
                if let Some(ep) = &ep {
                    for aa in all_sub(ep, 4)? {
                        addrs.push(addr_of(sub(&aa, 1)));
                    }
                }
                for a in &addrs {
                    if !seen_addr.insert(a.clone()) {
                        return Err(format!("duplicate endpoint with the same address {a}"));
                    }
                }
                // HealthStatus UNKNOWN (0) and HEALTHY (1) are used.
                let hs = e.uint(2);
                eps.push(Endpoint {
                    addrs,
                    healthy: hs <= 1,
                    weight: w,
                });
            }
            out.push(Locality {
                id,
                weight,
                priority,
                endpoints: eps,
            });
        }
        for (i, p) in sums.keys().enumerate() {
            if *p as usize != i {
                return Err(format!("priority {i} missing"));
            }
        }
        Ok(out)
    })();
    r.map(|l| (name.clone(), l)).map_err(|e| (name, e))
}
