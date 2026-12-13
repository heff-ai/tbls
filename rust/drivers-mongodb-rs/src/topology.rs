//! Server discovery and monitoring as mongo-go-driver v1.17.10 does it for one short-lived
//! client: `description.NewServer` (a server description from a hello reply), the topology
//! state machine of `topology/fsm.go`, the read-preference and latency selectors of
//! `description/server_selector.go`, the monitors' checks (dial, TLS, legacy hello) and
//! `Topology.SelectServer` with its timeout and `ServerSelectionError` text.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant, SystemTime};

use schema_rs::{Error, Result};

use crate::bson::{Bson, Document};
use crate::mlog::{Component, Kv, Level, V};
use crate::options::Tls;
use crate::readpref::{Mode, ReadPref};
use crate::wire::{self, Conn};

/// `description.ServerKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKind {
    Unknown,
    Standalone,
    RsMember,
    RsPrimary,
    RsSecondary,
    RsArbiter,
    RsGhost,
    Mongos,
    /// The single server of a `loadBalanced=true` topology (never monitored).
    LoadBalancer,
}

impl ServerKind {
    /// `ServerKind.String`.
    pub fn name(self) -> &'static str {
        match self {
            ServerKind::Unknown => "Unknown",
            ServerKind::Standalone => "Standalone",
            ServerKind::RsMember => "RSOther",
            ServerKind::RsPrimary => "RSPrimary",
            ServerKind::RsSecondary => "RSSecondary",
            ServerKind::RsArbiter => "RSArbiter",
            ServerKind::RsGhost => "RSGhost",
            ServerKind::Mongos => "Mongos",
            ServerKind::LoadBalancer => "LoadBalancer",
        }
    }

    /// The `ServerKind` value (a uint32 constant).
    pub fn value(self) -> i64 {
        match self {
            ServerKind::Unknown => 0,
            ServerKind::Standalone => 1,
            ServerKind::RsMember => 2,
            ServerKind::RsPrimary => 6,
            ServerKind::RsSecondary => 10,
            ServerKind::RsArbiter => 18,
            ServerKind::RsGhost => 34,
            ServerKind::Mongos => 256,
            ServerKind::LoadBalancer => 512,
        }
    }

    fn data_bearing(self) -> bool {
        matches!(
            self,
            ServerKind::RsPrimary
                | ServerKind::RsSecondary
                | ServerKind::Mongos
                | ServerKind::Standalone
        )
    }
}

/// `description.TopologyKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopologyKind {
    Unknown,
    Single,
    ReplicaSetNoPrimary,
    ReplicaSetWithPrimary,
    Sharded,
    LoadBalanced,
}

impl TopologyKind {
    /// `TopologyKind.String`.
    pub fn name(self) -> &'static str {
        match self {
            TopologyKind::Unknown => "Unknown",
            TopologyKind::Single => "Single",
            TopologyKind::ReplicaSetNoPrimary => "ReplicaSetNoPrimary",
            TopologyKind::ReplicaSetWithPrimary => "ReplicaSetWithPrimary",
            TopologyKind::Sharded => "Sharded",
            TopologyKind::LoadBalanced => "LoadBalanced",
        }
    }
}

/// A `LastError`: Go's text, or a check that ended in another crate's `Unsupported`
/// answer or a recorded Go crash (`Abort`, passed on unchanged by the next selection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastError {
    Go(String),
    Abort(String),
}

impl From<Error> for LastError {
    fn from(e: Error) -> LastError {
        match e {
            Error::Go(s) => LastError::Go(s),
            Error::Unsupported(s) => LastError::Abort(s),
        }
    }
}

/// `description.Server` (the fields SDAM and selection read).
#[derive(Debug, Clone)]
pub struct ServerDesc {
    pub addr: String,
    pub kind: ServerKind,
    pub canonical_addr: String,
    pub set_name: String,
    pub set_version: u32,
    pub election_id: [u8; 12],
    pub members: Vec<String>,
    /// (min, max) wire versions.
    pub wire: Option<(i32, i32)>,
    pub tags: Vec<(String, String)>,
    /// Average RTT in nanoseconds (Go's EWMA; here the check's round trip).
    pub average_rtt: Option<i64>,
    pub last_error: Option<LastError>,
    pub session_timeout_minutes: Option<i64>,
    pub last_write_ms: Option<i64>,
    pub last_update: Option<SystemTime>,
    pub heartbeat_interval: Duration,
    pub compression: Vec<String>,
    /// The hello's `topologyVersion` (SDAM error handling compares it).
    pub topology_version: Option<crate::wire::TopologyVersion>,
    /// `Hosts`, `Passives`, `Arbiters` and `Primary` as the hello gave them
    /// (`Server.Equal` compares them).
    pub hosts: Vec<String>,
    pub passives: Vec<String>,
    pub arbiters: Vec<String>,
    pub primary: String,
    /// The hello carried a `serviceId` (an ObjectID; a load balancer's backend).
    pub service_id: bool,
    /// The `serviceId` ObjectID (`ServiceID`).
    pub service_oid: Option<[u8; 12]>,
    /// `HelloOK`, `IsCryptd`, `Passive`, `ReadOnly` (the heartbeat log's reply document).
    pub hello_ok: bool,
    pub is_cryptd: bool,
    pub passive: bool,
    pub read_only: bool,
    /// `MaxBatchCount`, `MaxDocumentSize`, `MaxMessageSize` (Go's uint32 conversions).
    pub max_batch_count: u32,
    pub max_document_size: u32,
    pub max_message_size: u32,
}

/// `address.Address.Canonicalize()`.
pub fn canonicalize(a: &str) -> String {
    // Address.Network() looks at the address as given (an upper-case "SOCK" is tcp).
    let s = a.to_lowercase();
    if s.is_empty() || a.ends_with("sock") {
        return s;
    }
    match gonet::dial::split_host_port(&s) {
        Err(e) if e.contains("missing port in address") => format!("{s}:27017"),
        _ => s,
    }
}

impl ServerDesc {
    /// `NewDefaultServer` / `NewServerFromError`.
    pub fn unknown(addr: &str, err: Option<LastError>) -> ServerDesc {
        ServerDesc {
            addr: addr.to_string(),
            kind: ServerKind::Unknown,
            canonical_addr: String::new(),
            set_name: String::new(),
            set_version: 0,
            election_id: [0; 12],
            members: Vec::new(),
            wire: None,
            tags: Vec::new(),
            average_rtt: None,
            last_error: err,
            session_timeout_minutes: None,
            last_write_ms: None,
            last_update: None,
            heartbeat_interval: Duration::ZERO,
            compression: Vec::new(),
            topology_version: None,
            hosts: Vec::new(),
            passives: Vec::new(),
            arbiters: Vec::new(),
            primary: String::new(),
            service_id: false,
            service_oid: None,
            hello_ok: false,
            is_cryptd: false,
            passive: false,
            read_only: false,
            max_batch_count: 0,
            max_document_size: 0,
            max_message_size: 0,
        }
    }

    /// `description.Server.Equal` (what server selection compares a deprioritized
    /// server with).
    pub fn equal(&self, o: &ServerDesc) -> bool {
        let mut t1 = self.tags.clone();
        let mut t2 = o.tags.clone();
        t1.sort();
        t2.sort();
        let last = |e: &Option<LastError>| match e {
            Some(LastError::Go(t) | LastError::Abort(t)) => Some(t.clone()),
            None => None,
        };
        self.canonical_addr == o.canonical_addr
            && self.arbiters == o.arbiters
            && self.hosts == o.hosts
            && self.passives == o.passives
            && self.primary == o.primary
            && self.set_name == o.set_name
            && self.kind == o.kind
            && last(&self.last_error) == last(&o.last_error)
            && self.wire == o.wire
            && t1 == t2
            && self.set_version == o.set_version
            && self.election_id == o.election_id
            && self.session_timeout_minutes == o.session_timeout_minutes
            && match (self.topology_version, o.topology_version) {
                (None, None) => true,
                (a, b) => crate::wire::compare_to_incoming(a, b) == 0,
            }
    }

    /// `description.NewServer(addr, reply)`: a field of the wrong type stops the parse with
    /// Go's `expected '<key>' to be ...` last error (the fields read so far are kept).
    pub fn from_hello(addr: &str, reply: &Document) -> ServerDesc {
        let mut d = ServerDesc::unknown(addr, None);
        d.canonical_addr = addr.to_string();
        d.last_update = Some(SystemTime::now());
        use crate::bson::type_name;
        // StringValueOK: the bytes as Go keeps them (escapes for bytes that are not UTF-8).
        let s = |v: &Bson| match v {
            Bson::String(s) => crate::bson::utf8(s, "a hello string").ok(),
            _ => None,
        };
        let b = |v: &Bson| match v {
            Bson::Boolean(b) => Some(*b),
            _ => None,
        };
        // AsInt64OK / AsInt32OK: Go's numeric conversions.
        let as_i64 = |v: &Bson| crate::bson::as_int64_ok(v);
        let as_i32 = |v: &Bson| crate::bson::as_int64_ok(v).map(|x| x as i32);
        // bsonutil.StringSliceFromRawValue.
        let strings = |k: &str, v: &Bson| -> std::result::Result<Vec<String>, String> {
            let Bson::Array(a) = v else {
                return Err(format!(
                    "expected '{k}' to be an array but it's a BSON {}",
                    type_name(v)
                ));
            };
            a.values()
                .map(|x| {
                    s(x).ok_or_else(|| {
                        format!(
                            "expected '{k}' to be an array of strings, but found a BSON {}",
                            type_name(x)
                        )
                    })
                })
                .collect()
        };
        let (mut is_rs, mut primary, mut hidden, mut secondary, mut arbiter_only) =
            (false, false, false, false, false);
        let mut msg = String::new();
        let (mut hosts, mut passives, mut arbiters) = (Vec::new(), Vec::new(), Vec::new());
        let (mut minw, mut maxw) = (0i32, 0i32);
        for (k, v) in &reply.0 {
            let key = String::from_utf8_lossy(k);
            let want = |what: &str| {
                Err(format!(
                    "expected '{key}' to be {what} but it's a BSON {}",
                    type_name(v)
                ))
            };
            let r: std::result::Result<(), String> = match key.as_ref() {
                "arbiters" => strings("arbiters", v).map(|x| arbiters = x),
                "compression" => strings("compression", v).map(|x| d.compression = x),
                "hosts" => strings("hosts", v).map(|x| hosts = x),
                "passives" => strings("passives", v).map(|x| passives = x),
                "arbiterOnly" => b(v)
                    .map(|x| arbiter_only = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "hidden" => b(v)
                    .map(|x| hidden = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "secondary" => b(v)
                    .map(|x| secondary = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "isreplicaset" => b(v)
                    .map(|x| is_rs = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "isWritablePrimary" => b(v)
                    .map(|x| primary = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "iscryptd" => b(v)
                    .map(|x| d.is_cryptd = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "helloOk" => b(v)
                    .map(|x| d.hello_ok = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "passive" => b(v)
                    .map(|x| d.passive = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "readOnly" => b(v)
                    .map(|x| d.read_only = x)
                    .map_or_else(|| want("a boolean"), Ok),
                "ismaster" => b(v).map(|x| primary = x).map_or_else(
                    || {
                        Err(format!(
                            "expected legacy hello to be a boolean but it's a BSON {}",
                            type_name(v)
                        ))
                    },
                    Ok,
                ),
                "electionId" => match v {
                    Bson::ObjectId(o) => {
                        d.election_id = *o;
                        Ok(())
                    }
                    _ => want("a objectID"),
                },
                // A serviceId of another type is recorded but does not stop the parse.
                "serviceId" => {
                    d.service_id = true;
                    if let Bson::ObjectId(o) = v {
                        d.service_oid = Some(*o);
                    } else {
                        d.last_error = Some(LastError::Go(format!(
                            "expected 'serviceId' to be an ObjectId but it's a BSON {}",
                            type_name(v)
                        )));
                    }
                    Ok(())
                }
                "topologyVersion" => match v {
                    Bson::Document(tv) => {
                        let mut r = Ok(());
                        for (tk, x) in &tv.0 {
                            match (tk.as_slice(), x) {
                                (b"processId", Bson::ObjectId(_))
                                | (b"counter", Bson::Int64(_)) => {}
                                (b"processId", x) => {
                                    r = Err(format!(
                                        "expected 'processId' to be a objectID but it's a BSON {}",
                                        type_name(x)
                                    ));
                                    break;
                                }
                                (b"counter", x) => {
                                    r = Err(format!(
                                        "expected 'counter' to be an int64 but it's a BSON {}",
                                        type_name(x)
                                    ));
                                    break;
                                }
                                _ => {}
                            }
                        }
                        if r.is_ok() {
                            d.topology_version = crate::wire::topology_version_of(v);
                        }
                        r
                    }
                    _ => want("a document"),
                },
                "lastWrite" => match v {
                    Bson::Document(lw) => match lw.get("lastWriteDate") {
                        None => Ok(()),
                        Some(Bson::DateTime(ms)) => {
                            d.last_write_ms = Some(*ms);
                            Ok(())
                        }
                        Some(x) => Err(format!(
                            "expected 'lastWriteDate' to be a datetime but it's a BSON {}",
                            type_name(x)
                        )),
                    },
                    _ => want("a document"),
                },
                "logicalSessionTimeoutMinutes" => as_i64(v)
                    .map(|x| d.session_timeout_minutes = Some(x))
                    .map_or_else(|| want("an integer"), Ok),
                "maxBsonObjectSize" => as_i64(v)
                    .map(|x| d.max_document_size = x as u32)
                    .map_or_else(|| want("an integer"), Ok),
                "maxMessageSizeBytes" => as_i64(v)
                    .map(|x| d.max_message_size = x as u32)
                    .map_or_else(|| want("an integer"), Ok),
                "maxWriteBatchSize" => as_i64(v)
                    .map(|x| d.max_batch_count = x as u32)
                    .map_or_else(|| want("an integer"), Ok),
                "me" => s(v)
                    .map(|x| d.canonical_addr = canonicalize(&x))
                    .map_or_else(|| want("a string"), Ok),
                "maxWireVersion" => as_i32(v)
                    .map(|x| maxw = x)
                    .map_or_else(|| want("an integer"), Ok),
                "minWireVersion" => as_i32(v)
                    .map(|x| minw = x)
                    .map_or_else(|| want("an integer"), Ok),
                "msg" => s(v).map(|x| msg = x).map_or_else(|| want("a string"), Ok),
                "ok" => match as_i32(v) {
                    Some(1) => Ok(()),
                    Some(_) => Err("not ok".to_string()),
                    None => want("a boolean"),
                },
                "primary" => s(v)
                    .map(|x| d.primary = x)
                    .map_or_else(|| want("a string"), Ok),
                "setName" => s(v)
                    .map(|x| d.set_name = x)
                    .map_or_else(|| want("a string"), Ok),
                "setVersion" => as_i64(v)
                    .map(|x| d.set_version = x as u32)
                    .map_or_else(|| want("an integer"), Ok),
                // decodeStringMap; the map's order is Go's random map order, printed sorted
                // here (D8).
                "tags" => match v {
                    Bson::Document(t) => {
                        let mut tags = Vec::new();
                        let mut r = Ok(());
                        for (tk, tv) in &t.0 {
                            match s(tv) {
                                Some(val) => {
                                    let k = crate::bson::utf8(tk, "a tag name").unwrap_or_default();
                                    tags.retain(|(k2, _): &(String, String)| *k2 != k);
                                    tags.push((k, val));
                                }
                                None => {
                                    r = Err(format!(
                                        "expected 'tags' to be a document of strings, but found a BSON {}",
                                        type_name(tv)
                                    ));
                                    break;
                                }
                            }
                        }
                        if r.is_ok() {
                            d.tags = tags;
                        }
                        r
                    }
                    _ => want("a document"),
                },
                _ => Ok(()),
            };
            if let Err(e) = r {
                d.last_error = Some(LastError::Go(e));
                return d;
            }
        }
        for h in hosts.iter().chain(&passives).chain(&arbiters) {
            d.members.push(canonicalize(h));
        }
        d.hosts = hosts;
        d.passives = passives;
        d.arbiters = arbiters;
        d.kind = if is_rs {
            ServerKind::RsGhost
        } else if !d.set_name.is_empty() {
            if primary {
                ServerKind::RsPrimary
            } else if hidden {
                ServerKind::RsMember
            } else if secondary {
                ServerKind::RsSecondary
            } else if arbiter_only {
                ServerKind::RsArbiter
            } else {
                ServerKind::RsMember
            }
        } else if msg == "isdbgrid" {
            ServerKind::Mongos
        } else {
            ServerKind::Standalone
        };
        d.wire = Some((minw, maxw));
        d
    }

    /// The tag set as `%s` prints it, sorted by name (Go's comes from a map, D8).
    fn tags_text(&self) -> String {
        let mut tags: Vec<String> = self.tags.iter().map(|(k, v)| format!("{k}={v}")).collect();
        tags.sort();
        tags.join(",")
    }

    /// `topology.Server.String()` of a connected server (server selection log messages):
    /// the state, and the RTTs as durations (`Min RTT` is the RTT monitor's minimum, which
    /// needs 10 samples Go only takes in streaming mode every heartbeat interval; 0s).
    pub fn state_text(&self) -> String {
        let mut s = format!(
            "Addr: {}, Type: {}, State: Connected",
            self.addr,
            self.kind.name()
        );
        if !self.tags.is_empty() {
            s.push_str(&format!(", Tag sets: {}", self.tags_text()));
        }
        s.push_str(&format!(
            ", Average RTT: {}, Min RTT: 0s",
            crate::gostr::duration_string(i128::from(self.average_rtt.unwrap_or(0)))
        ));
        match &self.last_error {
            Some(LastError::Go(e) | LastError::Abort(e)) => {
                s.push_str(&format!(", Last error: {e}"))
            }
            None => {}
        }
        s
    }

    /// The heartbeat log's `reply`: `bson.Raw(bson.Marshal(struct{Server; Ok int32})).String()`
    /// of the description `NewServer` built (no RTT or heartbeat interval yet).
    pub fn log_reply(&self) -> String {
        let s = |x: &str| crate::bson::go_str(x);
        let strs = |v: &[String]| {
            if v.is_empty() {
                return Bson::Null;
            }
            let mut a = Document::new();
            for (i, x) in v.iter().enumerate() {
                a.push(&i.to_string(), s(x));
            }
            Bson::Array(a)
        };
        let ms = |t: SystemTime| match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
        };
        // time.Time{} as a BSON datetime.
        const ZERO_TIME_MS: i64 = -62_135_596_800_000;
        let mut tags = Document::new();
        let mut sorted = self.tags.clone();
        sorted.sort();
        for (i, (k, v)) in sorted.iter().enumerate() {
            tags.push(
                &i.to_string(),
                Bson::Document(Document::new().with("name", s(k)).with("value", s(v))),
            );
        }
        let mut d = Document::new();
        d.push("addr", s(&self.addr));
        d.push("arbiters", strs(&self.arbiters));
        d.push("averagertt", Bson::Int64(0));
        d.push("averagerttset", Bson::Boolean(false));
        d.push("compression", strs(&self.compression));
        d.push("canonicaladdr", s(&self.canonical_addr));
        d.push("electionid", Bson::ObjectId(self.election_id));
        d.push("heartbeatinterval", Bson::Int64(0));
        d.push("hellook", Bson::Boolean(self.hello_ok));
        d.push("hosts", strs(&self.hosts));
        d.push("iscryptd", Bson::Boolean(self.is_cryptd));
        // An error value marshals as an empty document (its fields are unexported).
        d.push(
            "lasterror",
            if self.last_error.is_some() {
                Bson::Document(Document::new())
            } else {
                Bson::Null
            },
        );
        d.push(
            "lastupdatetime",
            Bson::DateTime(self.last_update.map_or(ZERO_TIME_MS, ms)),
        );
        d.push(
            "lastwritetime",
            Bson::DateTime(self.last_write_ms.unwrap_or(ZERO_TIME_MS)),
        );
        d.push(
            "maxbatchcount",
            Bson::Int64(i64::from(self.max_batch_count)),
        );
        d.push(
            "maxdocumentsize",
            Bson::Int64(i64::from(self.max_document_size)),
        );
        d.push(
            "maxmessagesize",
            Bson::Int64(i64::from(self.max_message_size)),
        );
        d.push("members", strs(&self.members));
        d.push("passives", strs(&self.passives));
        d.push("passive", Bson::Boolean(self.passive));
        d.push("primary", s(&self.primary));
        d.push("readonly", Bson::Boolean(self.read_only));
        d.push(
            "serviceid",
            self.service_oid.map_or(Bson::Null, Bson::ObjectId),
        );
        let stm = self.session_timeout_minutes;
        d.push(
            "sessiontimeoutminutes",
            Bson::Int64(i64::from(stm.unwrap_or(0) as u32)),
        );
        d.push(
            "sessiontimeoutminutesptr",
            stm.map_or(Bson::Null, Bson::Int64),
        );
        d.push("setname", s(&self.set_name));
        d.push("setversion", Bson::Int64(i64::from(self.set_version)));
        d.push(
            "tags",
            if sorted.is_empty() {
                Bson::Null
            } else {
                Bson::Array(tags)
            },
        );
        d.push(
            "topologyversion",
            match self.topology_version {
                Some((p, c)) => Bson::Document(
                    Document::new()
                        .with("processid", Bson::ObjectId(p))
                        .with("counter", Bson::Int64(c)),
                ),
                None => Bson::Null,
            },
        );
        d.push("kind", Bson::Int64(self.kind.value()));
        d.push(
            "wireversion",
            match self.wire {
                Some((min, max)) => Bson::Document(
                    Document::new()
                        .with("min", Bson::Int32(min))
                        .with("max", Bson::Int32(max)),
                ),
                None => Bson::Null,
            },
        );
        d.push(
            "ok",
            Bson::Int32(if self.last_error.is_some() { 0 } else { 1 }),
        );
        crate::bson::go_document_string(&d).unwrap_or_default()
    }

    /// `Server.String()`. Go builds the tag set from a map (random order); the port
    /// prints it sorted by name, one of Go's orders (D8).
    fn text(&self) -> Result<String> {
        let mut s = format!("Addr: {}, Type: {}", self.addr, self.kind.name());
        if !self.tags.is_empty() {
            s.push_str(&format!(", Tag sets: {}", self.tags_text()));
        }
        if let Some(rtt) = self.average_rtt {
            s.push_str(&format!(", Average RTT: {rtt}"));
        }
        match &self.last_error {
            None => {}
            Some(LastError::Go(e)) => s.push_str(&format!(", Last error: {e}")),
            Some(LastError::Abort(e)) => return Err(Error::Unsupported(e.clone())),
        }
        Ok(s)
    }
}

/// `description.Topology` plus the `fsm` state.
#[derive(Debug, Clone)]
pub struct TopologyDesc {
    pub kind: TopologyKind,
    pub servers: Vec<ServerDesc>,
    pub set_name: String,
    max_election_id: [u8; 12],
    max_set_version: u32,
    pub compatibility_err: Option<String>,
    pub session_timeout_minutes: Option<i64>,
}

impl TopologyDesc {
    /// `Topology.String()` for log messages.
    pub fn text_lossy(&self) -> String {
        let mut servers = String::new();
        for s in &self.servers {
            servers.push_str("{ ");
            servers.push_str(
                &s.text()
                    .unwrap_or_else(|_| format!("Addr: {}, Type: {}", s.addr, s.kind.name())),
            );
            servers.push_str(" }, ");
        }
        format!("Type: {}, Servers: [{servers}]", self.kind.name())
    }

    /// `Topology.String()`.
    pub fn text(&self) -> Result<String> {
        let mut servers = String::new();
        for s in &self.servers {
            servers.push_str("{ ");
            servers.push_str(&s.text()?);
            servers.push_str(" }, ");
        }
        Ok(format!("Type: {}, Servers: [{servers}]", self.kind.name()))
    }

    fn find(&self, addr: &str) -> Option<usize> {
        let c = canonicalize(addr);
        self.servers.iter().position(|s| s.addr == c)
    }

    fn find_primary(&self) -> Option<usize> {
        self.servers
            .iter()
            .position(|s| s.kind == ServerKind::RsPrimary)
    }

    fn remove_addr(&mut self, addr: &str) {
        if let Some(i) = self.find(addr) {
            self.servers.remove(i);
        }
    }

    fn replace(&mut self, s: ServerDesc) {
        if let Some(i) = self.find(&s.addr)
            && let Some(slot) = self.servers.get_mut(i)
        {
            *slot = s;
        }
    }

    fn add(&mut self, addr: &str) {
        self.servers
            .push(ServerDesc::unknown(&canonicalize(addr), None));
    }

    fn check_if_has_primary(&mut self) {
        self.kind = if self.find_primary().is_some() {
            TopologyKind::ReplicaSetWithPrimary
        } else {
            TopologyKind::ReplicaSetNoPrimary
        };
    }

    /// `selectFSMSessionTimeout`.
    fn select_session_timeout(&self, s: &ServerDesc) -> Option<i64> {
        let old = self.session_timeout_minutes;
        // ptrutil.CompareInt64: 0 equal, 1 a>b, -1 a<b, 2 a non-nil b nil, -2 a nil b non-nil.
        let cmp = |a: Option<i64>, b: Option<i64>| match (a, b) {
            (Some(x), Some(y)) => x.cmp(&y) as i32,
            (Some(_), None) => 2,
            (None, Some(_)) => -2,
            (None, None) => 0,
        };
        let c = cmp(old, s.session_timeout_minutes);
        if s.kind.data_bearing() && (c == 1 || c == 2) {
            return s.session_timeout_minutes;
        }
        if old.is_some() {
            return old;
        }
        let mut timeout = s.session_timeout_minutes;
        for server in &self.servers {
            if !server.kind.data_bearing() {
                continue;
            }
            if cmp(timeout, server.session_timeout_minutes) <= 0 {
                continue;
            }
            timeout = server.session_timeout_minutes;
        }
        timeout
    }

    /// `fsm.apply`.
    pub fn apply(&mut self, s: ServerDesc) {
        self.session_timeout_minutes = self.select_session_timeout(&s);
        if self.find(&s.addr).is_none() {
            return;
        }
        match self.kind {
            TopologyKind::Unknown => match s.kind {
                ServerKind::Mongos => {
                    self.kind = TopologyKind::Sharded;
                    self.replace(s);
                }
                ServerKind::RsPrimary => self.update_rs_from_primary(s),
                ServerKind::RsSecondary | ServerKind::RsArbiter | ServerKind::RsMember => {
                    self.kind = TopologyKind::ReplicaSetNoPrimary;
                    self.update_rs_without_primary(s);
                }
                ServerKind::Standalone => {
                    if self.servers.len() > 1 {
                        self.remove_addr(&s.addr);
                    } else {
                        self.kind = TopologyKind::Single;
                        self.replace(s);
                    }
                }
                ServerKind::Unknown | ServerKind::RsGhost | ServerKind::LoadBalancer => {
                    self.replace(s)
                }
            },
            TopologyKind::Sharded => match s.kind {
                ServerKind::Mongos | ServerKind::Unknown => self.replace(s),
                _ => self.remove_addr(&s.addr),
            },
            TopologyKind::ReplicaSetNoPrimary => match s.kind {
                ServerKind::Standalone | ServerKind::Mongos => self.remove_addr(&s.addr),
                ServerKind::RsPrimary => self.update_rs_from_primary(s),
                ServerKind::RsSecondary | ServerKind::RsArbiter | ServerKind::RsMember => {
                    self.update_rs_without_primary(s)
                }
                ServerKind::Unknown | ServerKind::RsGhost | ServerKind::LoadBalancer => {
                    self.replace(s)
                }
            },
            TopologyKind::ReplicaSetWithPrimary => match s.kind {
                ServerKind::Standalone | ServerKind::Mongos => {
                    self.remove_addr(&s.addr);
                    self.check_if_has_primary();
                }
                ServerKind::RsPrimary => self.update_rs_from_primary(s),
                ServerKind::RsSecondary | ServerKind::RsArbiter | ServerKind::RsMember => {
                    self.update_rs_with_primary_from_member(s)
                }
                ServerKind::Unknown | ServerKind::RsGhost | ServerKind::LoadBalancer => {
                    self.replace(s);
                    self.check_if_has_primary();
                }
            },
            TopologyKind::Single => match s.kind {
                ServerKind::Unknown => self.replace(s),
                ServerKind::Standalone | ServerKind::Mongos => {
                    if self.set_name.is_empty() {
                        self.replace(s);
                    } else {
                        self.remove_addr(&s.addr);
                    }
                }
                _ => {
                    if !self.set_name.is_empty() && self.set_name != s.set_name {
                        let addr = s.addr.clone();
                        self.replace(ServerDesc::unknown(&addr, None));
                    } else {
                        self.replace(s);
                    }
                }
            },
            // No monitoring routine updates a load balanced topology.
            TopologyKind::LoadBalanced => return,
        }
        self.compatibility_err = None;
        for server in &self.servers {
            if let Some((min, max)) = server.wire {
                if max < 6 {
                    self.compatibility_err = Some(format!(
                        "server at {} reports wire version {max}, but this version of the Go driver requires at least 6 (MongoDB 3.6)",
                        server.addr
                    ));
                    return;
                }
                if min > 25 {
                    self.compatibility_err = Some(format!(
                        "server at {} requires wire version {min}, but this version of the Go driver only supports up to 25",
                        server.addr
                    ));
                    return;
                }
            }
        }
    }

    /// `hasStalePrimary` / `transferEVTuple`.
    fn transfer_ev_tuple(&mut self, s: &ServerDesc) -> bool {
        let cmp = s.election_id.cmp(&self.max_election_id);
        let wire_max = s.wire.map_or(0, |w| w.1);
        if wire_max >= 17 {
            let stale = cmp == std::cmp::Ordering::Less
                || (cmp != std::cmp::Ordering::Greater && s.set_version < self.max_set_version);
            if stale {
                self.check_if_has_primary();
                return false;
            }
            self.max_election_id = s.election_id;
            self.max_set_version = s.set_version;
            return true;
        }
        let stale = cmp == std::cmp::Ordering::Less || self.max_set_version > s.set_version;
        if s.set_version != 0 && s.election_id != [0; 12] {
            if stale {
                let mut u = ServerDesc::unknown(&s.addr, None);
                u.last_error = Some(LastError::Go(
                    "was a primary, but its set version or election id is stale".into(),
                ));
                self.replace(u);
                self.check_if_has_primary();
                return false;
            }
            self.max_election_id = s.election_id;
        }
        if s.set_version > self.max_set_version {
            self.max_set_version = s.set_version;
        }
        true
    }

    fn update_rs_from_primary(&mut self, s: ServerDesc) {
        if self.set_name.is_empty() {
            self.set_name = s.set_name.clone();
        } else if self.set_name != s.set_name {
            self.remove_addr(&s.addr);
            self.check_if_has_primary();
            return;
        }
        if !self.transfer_ev_tuple(&s) {
            return;
        }
        if let Some(j) = self.find_primary()
            && let Some(slot) = self.servers.get_mut(j)
        {
            let mut u = ServerDesc::unknown(&slot.addr, None);
            u.last_error = Some(LastError::Go(
                "was a primary, but a new primary was discovered".into(),
            ));
            *slot = u;
        }
        let members = s.members.clone();
        self.replace(s);
        self.servers.retain(|x| members.contains(&x.addr));
        for m in &members {
            if self.find(m).is_none() {
                self.add(m);
            }
        }
        self.check_if_has_primary();
    }

    fn update_rs_with_primary_from_member(&mut self, s: ServerDesc) {
        if self.set_name != s.set_name || s.addr != s.canonical_addr {
            self.remove_addr(&s.addr);
            self.check_if_has_primary();
            return;
        }
        self.replace(s);
        if self.find_primary().is_none() {
            self.kind = TopologyKind::ReplicaSetNoPrimary;
        }
    }

    fn update_rs_without_primary(&mut self, s: ServerDesc) {
        if self.set_name.is_empty() {
            self.set_name = s.set_name.clone();
        } else if self.set_name != s.set_name {
            self.remove_addr(&s.addr);
            return;
        }
        for m in &s.members {
            if self.find(m).is_none() {
                self.add(m);
            }
        }
        if s.addr != s.canonical_addr {
            self.remove_addr(&s.addr);
            return;
        }
        self.replace(s);
    }
}

/// A server selector: `CompositeSelector([ReadPrefSelector(rp), LatencySelector(t)])`,
/// wrapped like `opServerSelector` with the server a retry deprioritizes.
#[derive(Debug, Clone)]
pub struct Selector {
    pub read_pref: ReadPref,
    pub latency: Duration,
    /// `filterDeprioritizedServers`: the failed server of a retry in a sharded cluster (its
    /// connection's description); a candidate at its address that equals it is left out
    /// unless that leaves none.
    pub deprioritized: Option<ServerDesc>,
}

fn by_kind(c: Vec<&ServerDesc>, k: ServerKind) -> Vec<&ServerDesc> {
    c.into_iter().filter(|s| s.kind == k).collect()
}

fn by_tag_sets<'a>(c: Vec<&'a ServerDesc>, sets: &[Vec<(String, String)>]) -> Vec<&'a ServerDesc> {
    if sets.is_empty() {
        return c;
    }
    for ts in sets {
        if ts.is_empty() {
            return c;
        }
        let r: Vec<&ServerDesc> = c
            .iter()
            .copied()
            .filter(|s| !s.tags.is_empty() && ts.iter().all(|t| s.tags.iter().any(|x| x == t)))
            .collect();
        if !r.is_empty() {
            return r;
        }
    }
    Vec::new()
}

impl Selector {
    /// `selectServerFromDescription` without the random pick: the suitable servers, or the
    /// selector's error text.
    pub fn suitable<'a>(
        &self,
        t: &'a TopologyDesc,
    ) -> std::result::Result<Vec<&'a ServerDesc>, String> {
        let allowed: Vec<&ServerDesc> = t
            .servers
            .iter()
            .filter(|s| s.kind != ServerKind::Unknown)
            .collect();
        let candidates = match t.kind {
            TopologyKind::Single => allowed,
            TopologyKind::ReplicaSetNoPrimary | TopologyKind::ReplicaSetWithPrimary => {
                self.select_for_replica_set(t, allowed)?
            }
            TopologyKind::Sharded => by_kind(allowed, ServerKind::Mongos),
            TopologyKind::LoadBalanced => allowed,
            TopologyKind::Unknown => Vec::new(),
        };
        let selected = self.latency(candidates);
        let Some(dp) = &self.deprioritized else {
            return Ok(selected);
        };
        let allowed: Vec<&ServerDesc> = selected
            .iter()
            .copied()
            .filter(|c| c.addr != dp.addr || !dp.equal(c))
            .collect();
        Ok(if allowed.is_empty() {
            selected
        } else {
            allowed
        })
    }

    fn secondaries<'a>(&self, c: &[&'a ServerDesc]) -> Vec<&'a ServerDesc> {
        let secondaries = by_kind(c.to_vec(), ServerKind::RsSecondary);
        let Some(max) = self.read_pref.max_staleness else {
            return secondaries;
        };
        if secondaries.is_empty() {
            return secondaries;
        }
        let ms = |t: Option<SystemTime>| {
            t.and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or(0i128, |d| d.as_millis() as i128)
        };
        let max_ms = max.as_millis() as i128;
        let primaries = by_kind(c.to_vec(), ServerKind::RsPrimary);
        match primaries.first() {
            None => {
                let base = secondaries
                    .iter()
                    .map(|s| i128::from(s.last_write_ms.unwrap_or(0)))
                    .max()
                    .unwrap_or(0);
                secondaries
                    .into_iter()
                    .filter(|s| {
                        base - i128::from(s.last_write_ms.unwrap_or(0))
                            + s.heartbeat_interval.as_millis() as i128
                            <= max_ms
                    })
                    .collect()
            }
            Some(p) => secondaries
                .into_iter()
                .filter(|s| {
                    (ms(s.last_update) - i128::from(s.last_write_ms.unwrap_or(0)))
                        - (ms(p.last_update) - i128::from(p.last_write_ms.unwrap_or(0)))
                        + s.heartbeat_interval.as_millis() as i128
                        <= max_ms
                })
                .collect(),
        }
    }

    fn select_for_replica_set<'a>(
        &self,
        t: &TopologyDesc,
        c: Vec<&'a ServerDesc>,
    ) -> std::result::Result<Vec<&'a ServerDesc>, String> {
        if let Some(ms) = self.read_pref.max_staleness {
            if ms < Duration::from_secs(90) {
                return Err(format!(
                    "max staleness ({}) must be greater than or equal to 90s",
                    crate::gostr::duration_string(ms.as_nanos() as i128)
                ));
            }
            if let Some(s) = t.servers.first()
                && ms < s.heartbeat_interval + Duration::from_secs(10)
            {
                return Err(format!(
                    "max staleness ({}) must be greater than or equal to the heartbeat interval ({}) plus idle write period (10s)",
                    crate::gostr::duration_string(ms.as_nanos() as i128),
                    crate::gostr::duration_string(s.heartbeat_interval.as_nanos() as i128)
                ));
            }
        }
        let sets = &self.read_pref.tag_sets;
        Ok(match self.read_pref.mode {
            Mode::Primary => by_kind(c, ServerKind::RsPrimary),
            Mode::PrimaryPreferred => {
                let p = by_kind(c.clone(), ServerKind::RsPrimary);
                if p.is_empty() {
                    by_tag_sets(self.secondaries(&c), sets)
                } else {
                    p
                }
            }
            Mode::SecondaryPreferred => {
                let s = by_tag_sets(self.secondaries(&c), sets);
                if s.is_empty() {
                    by_kind(c, ServerKind::RsPrimary)
                } else {
                    s
                }
            }
            Mode::Secondary => by_tag_sets(self.secondaries(&c), sets),
            Mode::Nearest => {
                let mut v = by_kind(c.clone(), ServerKind::RsPrimary);
                v.extend(self.secondaries(&c));
                by_tag_sets(v, sets)
            }
        })
    }

    fn latency<'a>(&self, c: Vec<&'a ServerDesc>) -> Vec<&'a ServerDesc> {
        if c.len() < 2 {
            return c;
        }
        let Some(min) = c.iter().filter_map(|s| s.average_rtt).min() else {
            return c;
        };
        let max = min.saturating_add(i64::try_from(self.latency.as_nanos()).unwrap_or(i64::MAX));
        let viable: Vec<&ServerDesc> = c
            .iter()
            .copied()
            .filter(|s| s.average_rtt.is_some_and(|r| r <= max))
            .collect();
        viable
    }
}

/// What a monitor needs to check a server.
#[derive(Debug, Clone)]
pub struct CheckOptions {
    /// Resolver inputs for dialing (the system's unless a test gives others).
    pub dialer: gonet::Dialer,
    pub connect_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub tls: Option<Tls>,
    pub app_name: String,
    pub compressors: Vec<String>,
}

/// A finished check: the description, the `$clusterTime` the reply carried, and what the
/// heartbeat log messages print.
pub struct CheckResult {
    pub desc: ServerDesc,
    pub cluster_time: Option<Bson>,
    /// The hello answered (`Server heartbeat succeeded`; its description may still carry a
    /// parse error as its last error).
    pub ok: bool,
    /// The hello's `connectionId` (`serverConnectionId`).
    pub server_conn_id: Option<i64>,
    /// The monitoring connection's `<addr>[-n]` id.
    pub conn_id: Option<String>,
}

/// One check (`Server.check` on a new connection: dial, TLS, handshake hello). `fresh`: Go
/// opens a new monitoring connection for this check (the first one, or after a failed one),
/// whose handshake takes two request ids; a check on Go's open connection takes one.
pub fn check(addr: &str, o: &CheckOptions, fresh: bool) -> CheckResult {
    let fail = |e: Error| CheckResult {
        desc: ServerDesc::unknown(addr, Some(e.into())),
        cluster_time: None,
        ok: false,
        server_conn_id: None,
        conn_id: None,
    };
    let stream = match wire::dial(&o.dialer, addr, o.connect_timeout, o.tls.as_ref()) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let mut conn = Conn::new(stream, addr);
    if !o.connect_timeout.is_zero() {
        conn.set_timeouts(Some(o.connect_timeout));
    }
    if fresh {
        // Operation.Execute takes a request id, then the legacy handshake's OP_QUERY takes
        // its own (createLegacyHandshakeWireMessage): the shared counter the logged
        // operationId / requestId values come from.
        wire::next_request_id();
    }
    let hello = match wire::hello_command(&o.app_name, &o.compressors, None, None, false) {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    let start = Instant::now();
    // unwrapConnectionError: the handshake's error itself. The hello operation's errors are
    // driver.Errors: a network error ` <text>: <text>`, a server error `(Name) msg`.
    let reply = match conn.legacy_command(&hello) {
        Ok(r) => r,
        Err(Error::Go(t)) if conn.network_error => return fail(Error::Go(format!(" {t}: {t}"))),
        Err(e) => return fail(e),
    };
    let reply = match wire::check_ok(reply.clone()) {
        Ok(_) => reply,
        Err(e) if e.code_name.is_empty() => return fail(Error::Go(format!(" {}", e.message))),
        Err(e) => return fail(Error::Go(format!("({}) {}", e.code_name, e.message))),
    };
    let rtt = i64::try_from(start.elapsed().as_nanos()).unwrap_or(i64::MAX);
    let mut d = ServerDesc::from_hello(addr, &reply);
    if d.last_error.is_none() {
        d.average_rtt = Some(rtt);
        d.heartbeat_interval = o.heartbeat_interval;
    }
    CheckResult {
        desc: d,
        cluster_time: reply.get("$clusterTime").cloned(),
        ok: true,
        server_conn_id: reply.get("connectionId").and_then(crate::bson::as_int64_ok),
        conn_id: Some(conn.id.clone()),
    }
}

/// What the topology's log messages need beyond the check options.
#[derive(Debug, Clone, Default)]
pub struct LogConfig {
    /// The connection string's hosts as written (`RawHosts`: third-party service notices).
    pub raw_hosts: Vec<String>,
    /// `isStreamingEnabled`: the monitors use the streaming protocol with servers that
    /// support it (`serverMonitoringMode` stream, or auto outside a FaaS environment).
    pub streaming: bool,
    /// The pool options `Connection pool created` prints.
    pub max_idle_time_ms: i64,
    pub min_pool_size: u64,
    pub max_pool_size: u64,
    pub max_connecting: u64,
}

/// A monitor's log state.
#[derive(Debug, Clone, Default)]
struct MonitorLog {
    /// The monitoring connection's `serverConnectionId` once a hello answered.
    server_conn_id: Option<i64>,
    /// An awaited (streaming) hello outstanding since then, on that connection.
    awaited: Option<(Instant, String)>,
    /// Go's monitoring connection is open (the last check succeeded): the next check reuses
    /// it, so its hello takes one request id instead of a new connection's two.
    conn_open: bool,
    /// `monitorOnce.Do(s.rttMonitor.connect)` ran for this server.
    rtt_started: bool,
}

/// `Topology.Equal`: the same kind and, by address, servers that are `Server.Equal`.
fn topo_equal(a: &TopologyDesc, b: &TopologyDesc) -> bool {
    a.kind == b.kind
        && a.servers.len() == b.servers.len()
        && a.servers.iter().all(|s| {
            b.servers
                .iter()
                .find(|o| o.addr == s.addr)
                .is_some_and(|o| s.equal(o))
        })
}

/// The topology of one client: the description and its monitors.
pub struct Topology {
    pub desc: TopologyDesc,
    opts: CheckOptions,
    tx: Sender<CheckResult>,
    rx: Receiver<CheckResult>,
    in_flight: HashMap<String, Instant>,
    /// Per server: when its monitor started (the phase of Go's `minHeartbeatInterval`
    /// ticker) and when its last check after the first one took a tick.
    last_check: HashMap<String, (Instant, Instant)>,
    /// The client's cluster clock (`$clusterTime` with the highest timestamp seen).
    pub cluster_time: Option<Bson>,
    /// The loggers (ADR-019: user-configurable logging).
    pub log: crate::mlog::Loggers,
    /// `topologyId`.
    pub id: [u8; 12],
    log_cfg: LogConfig,
    monitors: HashMap<String, MonitorLog>,
    /// Per pool (server): the last `driverConnectionId` given.
    pool_ids: HashMap<String, u64>,
    /// The running operation's name and id for server selection messages.
    pub op_log: (String, i32),
    /// Pools paused by a clear (`poolPaused`); a later non-Unknown description of the server
    /// makes them ready again (`pool.ready`, logged).
    paused: HashSet<String>,
}

/// `$clusterTime.clusterTime` as (t, i) for ordering.
fn cluster_ts(ct: &Bson) -> Option<(u32, u32)> {
    match ct {
        Bson::Document(d) => match d.get("clusterTime") {
            Some(Bson::Timestamp(t, i)) => Some((*t, *i)),
            _ => None,
        },
        _ => None,
    }
}

/// The minimum time between two checks of a server (`minHeartbeatInterval`).
const MIN_HEARTBEAT: Duration = Duration::from_millis(500);

/// The first tick of a `minHeartbeatInterval` ticker started at `start` after `taken`.
fn next_tick(start: Instant, taken: Instant) -> Instant {
    let since = taken.saturating_duration_since(start).as_nanos();
    let step = MIN_HEARTBEAT.as_nanos();
    let ticks = u32::try_from(since / step + 1).unwrap_or(u32::MAX);
    start + MIN_HEARTBEAT * ticks
}

impl Topology {
    /// `Topology.Connect`: the initial description and a first check of every seed.
    pub fn new(
        seeds: &[String],
        replica_set: Option<&str>,
        direct: bool,
        load_balanced: bool,
        opts: CheckOptions,
        log: crate::mlog::Loggers,
        log_cfg: LogConfig,
    ) -> Topology {
        let (tx, rx) = channel();
        let mut desc = TopologyDesc {
            kind: TopologyKind::Unknown,
            servers: Vec::new(),
            set_name: String::new(),
            max_election_id: [0; 12],
            max_set_version: 0,
            compatibility_err: None,
            session_timeout_minutes: None,
        };
        if let Some(rs) = replica_set {
            desc.set_name = rs.to_string();
            desc.kind = TopologyKind::ReplicaSetNoPrimary;
        }
        if direct {
            desc.kind = TopologyKind::Single;
        }
        for s in seeds {
            let a = canonicalize(s);
            if desc.find(&a).is_none() {
                desc.servers.push(ServerDesc::unknown(&a, None));
            }
        }
        let mut t = Topology {
            desc,
            opts,
            tx,
            rx,
            in_flight: HashMap::new(),
            last_check: HashMap::new(),
            cluster_time: None,
            log,
            id: crate::mlog::new_object_id(),
            log_cfg,
            monitors: HashMap::new(),
            pool_ids: HashMap::new(),
            op_log: (String::new(), 0),
            paused: HashSet::new(),
        };
        // topology.New publishes the opening; Connect the first description change and the
        // servers (pools and monitors).
        t.log_topology(Level::Debug, "Starting topology monitoring", Vec::new());
        let empty = "Type: Unknown, Servers: []".to_string();
        if load_balanced {
            // Topology.Connect in LoadBalanced mode: the first seed as a LoadBalancer, no
            // monitoring routine.
            t.desc.kind = TopologyKind::LoadBalanced;
            t.desc.servers.truncate(1);
            let unknown = t.desc.text_lossy();
            t.log_desc_changed(empty, unknown.clone());
            let addrs = t.addrs();
            for a in &addrs {
                t.log_server_added(a);
            }
            for s in &mut t.desc.servers {
                s.kind = ServerKind::LoadBalancer;
            }
            let lb = t.desc.text_lossy();
            t.log_desc_changed(unknown, lb);
        } else {
            let now = t.desc.text_lossy();
            t.log_desc_changed(empty, now);
            for a in t.addrs() {
                t.log_server_added(&a);
            }
        }
        t.log_third_party();
        t.check_due();
        t
    }

    fn addrs(&self) -> Vec<String> {
        self.desc.servers.iter().map(|s| s.addr.clone()).collect()
    }

    /// `logTopologyMessage`.
    fn log_topology(&self, level: Level, msg: &str, mut kv: Kv) {
        let l = &self.log.topology;
        if !l.enabled(level, Component::Topology) {
            return;
        }
        kv.insert(0, ("topologyId", V::S(crate::mlog::hex(&self.id))));
        l.print(level, Component::Topology, msg, kv);
    }

    fn log_desc_changed(&self, prev: String, new: String) {
        self.log_topology(
            Level::Debug,
            "Topology description changed",
            vec![
                ("previousDescription", V::S(prev)),
                ("newDescription", V::S(new)),
            ],
        );
    }

    /// `logServerMessage` (the monitor's connection ids).
    fn log_server(&self, addr: &str, msg: &str, extra: Kv) {
        let l = &self.log.topology;
        if !l.enabled(Level::Debug, Component::Topology) {
            return;
        }
        let (host, port) = crate::mlog::host_port(addr);
        let mut kv: Kv = vec![
            ("driverConnectionId", V::U(0)),
            ("serverHost", V::S(host)),
            ("topologyId", V::S(crate::mlog::hex(&self.id))),
        ];
        if let Some(id) = self.monitors.get(addr).and_then(|m| m.server_conn_id) {
            kv.push(("serverConnectionId", V::I(id)));
        }
        if let Some(p) = port {
            kv.push(("serverPort", V::I(p)));
        }
        kv.extend(extra);
        l.print(Level::Debug, Component::Topology, msg, kv);
    }

    /// `logPoolMessage`.
    pub fn log_pool(&self, addr: &str, msg: &str, extra: Kv) {
        let l = &self.log.topology;
        if !l.enabled(Level::Debug, Component::Connection) {
            return;
        }
        let mut kv: Kv = Vec::new();
        let (host, port) = crate::mlog::host_port(addr);
        kv.push(("serverHost", V::S(host)));
        kv.extend(extra);
        if let Some(p) = port {
            kv.push(("serverPort", V::I(p)));
        }
        l.print(Level::Debug, Component::Connection, msg, kv);
    }

    /// The next `driverConnectionId` of a server's pool.
    pub fn next_pool_id(&mut self, addr: &str) -> u64 {
        let n = self.pool_ids.entry(addr.to_string()).or_insert(0);
        *n += 1;
        *n
    }

    /// `pool.clear(err, serviceID)`: the pool's connections become stale and, outside load
    /// balanced mode, the pool is paused until the server is known again. Logged every time
    /// (also when already paused), with the service id (`null` outside load balanced mode).
    pub fn clear_pool(&mut self, addr: &str, service_id: Option<[u8; 12]>) {
        let sid = match service_id {
            Some(o) => V::S(crate::mlog::hex(&o)),
            None => V::Null,
        };
        self.log_pool(addr, "Connection pool cleared", vec![("serviceId", sid)]);
        if service_id.is_none() {
            self.paused.insert(addr.to_string());
        }
    }

    /// `Server.updateDescription`'s `pool.ready()` for a description other than Unknown: a
    /// paused pool is ready again (logged).
    fn ready_pool(&mut self, addr: &str, kind: ServerKind) {
        if kind != ServerKind::Unknown && self.paused.remove(addr) {
            self.log_pool(addr, "Connection pool ready", Vec::new());
        }
    }

    /// `ConnectServer`: the pool created, the server's monitoring started, the pool ready.
    fn log_server_added(&self, addr: &str) {
        let c = &self.log_cfg;
        self.log_pool(
            addr,
            "Connection pool created",
            vec![
                ("maxIdleTimeMS", V::I(c.max_idle_time_ms)),
                ("minPoolSize", V::U(c.min_pool_size)),
                ("maxPoolSize", V::U(c.max_pool_size)),
                ("maxConnecting", V::U(c.max_connecting)),
            ],
        );
        self.log_server(addr, "Starting server monitoring", Vec::new());
        self.log_pool(addr, "Connection pool ready", Vec::new());
    }

    /// `logTopologyThirdPartyUsage`: one notice per service among the connection string's
    /// hosts.
    fn log_third_party(&self) {
        const MESSAGES: [&str; 2] = [
            "You appear to be connected to a CosmosDB cluster. For more information regarding feature compatibility and support please visit https://www.mongodb.com/supportability/cosmosdb",
            "You appear to be connected to a DocumentDB cluster. For more information regarding feature compatibility and support please visit https://www.mongodb.com/supportability/documentdb",
        ];
        const SUFFIXES: [(&str, usize); 3] = [
            (".cosmos.azure.com", 0),
            (".docdb.amazonaws.com", 1),
            (".docdb-elastic.amazonaws.com", 1),
        ];
        if !self.log.topology.enabled(Level::Info, Component::Topology) {
            return;
        }
        let mut seen = [false; 2];
        for raw in &self.log_cfg.raw_hosts {
            let host = gonet::dial::split_host_port(raw).map_or_else(|_| raw.clone(), |(h, _)| h);
            for (suffix, env) in SUFFIXES {
                if !host.ends_with(suffix) {
                    continue;
                }
                if seen[env] {
                    break;
                }
                seen[env] = true;
                self.log_topology(Level::Info, MESSAGES[env], Vec::new());
            }
        }
    }

    /// `Topology.String()`: the kind and every server's state.
    fn state_text(&self) -> String {
        let mut servers = String::new();
        for s in &self.desc.servers {
            servers.push_str("{ ");
            servers.push_str(&s.state_text());
            servers.push_str(" }, ");
        }
        format!("Type: {}, Servers: [{servers}]", self.desc.kind.name())
    }

    /// `logServerSelection` for the running operation.
    fn log_selection(&self, level: Level, msg: &str, extra: Kv) {
        let l = &self.log.topology;
        if !l.enabled(level, Component::ServerSelection) {
            return;
        }
        let mut kv: Kv = vec![
            ("selector", V::S(String::new())),
            ("operation", V::S(self.op_log.0.clone())),
            ("topologyDescription", V::S(self.state_text())),
            ("operationId", V::I(i64::from(self.op_log.1))),
        ];
        kv.extend(extra);
        l.print(level, Component::ServerSelection, msg, kv);
    }

    /// `Server selection failed` with Go's error text.
    pub fn log_selection_failed(&self, failure: &str) {
        self.log_selection(
            Level::Debug,
            "Server selection failed",
            vec![("failure", V::S(failure.to_string()))],
        );
    }

    fn log_selection_succeeded(&self, addr: &str) {
        let (host, port) = crate::mlog::host_port(addr);
        self.log_selection(
            Level::Debug,
            "Server selection succeeded",
            vec![
                ("serverHost", V::S(host)),
                ("serverPort", V::I(port.unwrap_or(0))),
            ],
        );
    }

    /// Apply a server description, with Go's log messages: the description change, servers
    /// removed (monitoring stopped) and added (pool and monitor).
    fn apply_logged(&mut self, d: ServerDesc) {
        let prev = self.desc.clone();
        self.desc.apply(d);
        for s in &prev.servers {
            if self.desc.find(&s.addr).is_none() {
                self.monitors.remove(&s.addr);
                self.log_server_closed(&s.addr);
            }
        }
        for s in self.addrs() {
            if prev.find(&s).is_none() {
                self.log_server_added(&s);
            }
        }
        if !topo_equal(&prev, &self.desc) {
            let new = self.desc.text_lossy();
            self.log_desc_changed(prev.text_lossy(), new);
        }
    }

    /// `publishServerClosedEvent`.
    fn log_server_closed(&self, addr: &str) {
        let (host, port) = crate::mlog::host_port(addr);
        self.log_topology(
            Level::Debug,
            "Stopped server monitoring",
            vec![
                ("serverHost", V::S(host)),
                ("serverPort", V::I(port.unwrap_or(0))),
            ],
        );
    }

    /// `Topology.Disconnect` after the client closed its connections: per server the
    /// awaited heartbeat cancelled, the idle connections closed, the pool closed, the
    /// monitoring stopped; then the topology's monitoring.
    pub fn close(&mut self, idle: &[(String, u64)]) {
        for addr in self.addrs() {
            if let Some((start, conn)) = self.monitors.get(&addr).and_then(|m| m.awaited.clone()) {
                let t = format!(
                    "connection({conn}) incomplete read of message header: context canceled"
                );
                self.log_server(
                    &addr,
                    "Server heartbeat failed",
                    vec![
                        ("awaited", V::B(true)),
                        ("durationMS", V::I(crate::mlog::millis(start.elapsed()))),
                        ("failure", V::S(format!(" {t}: {t}"))),
                    ],
                );
            }
            for (a, id) in idle {
                if *a == addr {
                    self.log_pool(
                        &addr,
                        "Connection closed",
                        vec![
                            ("driverConnectionId", V::U(*id)),
                            ("reason", "Connection pool was closed".into()),
                        ],
                    );
                }
            }
            self.log_pool(&addr, "Connection pool closed", Vec::new());
            self.log_server_closed(&addr);
        }
        self.log_topology(Level::Debug, "Stopped topology monitoring", Vec::new());
    }

    /// Advance the cluster clock.
    pub fn advance_cluster_time(&mut self, ct: Option<&Bson>) {
        let Some(ct) = ct else { return };
        let Some(new) = cluster_ts(ct) else { return };
        let newer = match self.cluster_time.as_ref().and_then(cluster_ts) {
            Some(old) => new > old,
            None => true,
        };
        if newer {
            self.cluster_time = Some(ct.clone());
        }
    }

    /// Start a check of every server not being checked and not checked in the last
    /// `minHeartbeatInterval`; returns the earliest time a held-back check may start.
    fn check_due(&mut self) -> Option<Instant> {
        if self.desc.kind == TopologyKind::LoadBalanced {
            return None;
        }
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        let addrs: Vec<String> = self.desc.servers.iter().map(|s| s.addr.clone()).collect();
        for addr in addrs {
            if self.in_flight.contains_key(&addr) {
                continue;
            }
            // Go's monitor waits for a tick of `time.NewTicker(minHeartbeatInterval)` started
            // with it before every check but the first: a tick passed since the last one taken
            // is buffered (check now), else the check waits for the next one.
            if let Some(&(start, taken)) = self.last_check.get(&addr) {
                let ready = next_tick(start, taken);
                if ready > now {
                    next = Some(next.map_or(ready, |n: Instant| n.min(ready)));
                    continue;
                }
                self.last_check.insert(addr.clone(), (start, now));
            } else {
                self.last_check.insert(addr.clone(), (now, now));
            }
            self.in_flight.insert(addr.clone(), now);
            // An awaited hello is already outstanding on a streaming monitor.
            if self.monitors.get(&addr).is_none_or(|m| m.awaited.is_none()) {
                self.log_server(
                    &addr,
                    "Server heartbeat started",
                    vec![("awaited", V::B(false))],
                );
            }
            let tx = self.tx.clone();
            let opts = self.opts.clone();
            let fresh = !self.monitors.get(&addr).is_some_and(|m| m.conn_open);
            std::thread::spawn(move || {
                let _ = tx.send(check(&addr, &opts, fresh));
            });
        }
        next
    }

    fn apply_result(&mut self, r: CheckResult) {
        let d = r.desc;
        let started = self.in_flight.remove(&d.addr);
        self.advance_cluster_time(r.cluster_time.as_ref());
        let mon = self.monitors.entry(d.addr.clone()).or_default().clone();
        let (awaited, since) = match &mon.awaited {
            Some((t, _)) => (true, *t),
            None => (false, started.unwrap_or_else(Instant::now)),
        };
        let duration = V::I(crate::mlog::millis(since.elapsed()));
        if let Some(m) = self.monitors.get_mut(&d.addr) {
            // Go closes the monitoring connection after a failed check.
            m.conn_open = r.ok;
        }
        if r.ok {
            if let Some(m) = self.monitors.get_mut(&d.addr) {
                m.server_conn_id = r.server_conn_id.or(m.server_conn_id);
            }
            if self.log.topology.enabled(Level::Debug, Component::Topology) {
                self.log_server(
                    &d.addr,
                    "Server heartbeat succeeded",
                    vec![
                        ("awaited", V::B(awaited)),
                        ("durationMS", duration),
                        ("reply", V::S(d.log_reply())),
                    ],
                );
            }
        } else {
            let failure = match &d.last_error {
                Some(LastError::Go(t) | LastError::Abort(t)) => t.clone(),
                None => String::new(),
            };
            self.log_server(
                &d.addr,
                "Server heartbeat failed",
                vec![
                    ("awaited", V::B(awaited)),
                    ("durationMS", duration),
                    ("failure", V::S(failure)),
                ],
            );
            if let Some(m) = self.monitors.get_mut(&d.addr) {
                m.awaited = None;
                m.server_conn_id = None;
            }
        }
        let addr = d.addr.clone();
        let streamable = r.ok
            && self.log_cfg.streaming
            && d.kind != ServerKind::Unknown
            && d.topology_version.is_some();
        let before: Vec<String> = self.desc.servers.iter().map(|s| s.addr.clone()).collect();
        let failed = !r.ok;
        self.ready_pool(&addr, d.kind);
        self.apply_logged(d);
        // Server.update: a check that failed clears the pool once the description is Unknown.
        if failed && self.desc.find(&addr).is_some() {
            self.clear_pool(&addr, None);
        }
        // The monitor's next check is an awaited hello on the same connection.
        if streamable && self.desc.find(&addr).is_some() {
            let first_await = mon.awaited.is_none();
            let conn = r
                .conn_id
                .clone()
                .or(mon.awaited.map(|a| a.1))
                .unwrap_or_default();
            // Request ids Go takes now: the awaited hello's Execute when streaming starts
            // (later awaited hellos are the checks themselves), then, once per server, the
            // RTT monitor's new connection (Execute + legacy OP_QUERY handshake).
            if first_await {
                wire::next_request_id();
            }
            if let Some(m) = self.monitors.get_mut(&addr) {
                if !m.rtt_started {
                    m.rtt_started = true;
                    wire::next_request_id();
                    wire::next_request_id();
                }
                m.awaited = Some((Instant::now(), conn));
            }
            self.log_server(
                &addr,
                "Server heartbeat started",
                vec![("awaited", V::B(true))],
            );
        } else if let Some(m) = self.monitors.get_mut(&addr) {
            m.awaited = None;
        }
        // Servers the state machine added are checked at once (Topology.addServer).
        if self
            .desc
            .servers
            .iter()
            .any(|s| !before.contains(&s.addr) && !self.in_flight.contains_key(&s.addr))
        {
            self.check_due();
        }
    }

    /// Take every finished check without waiting.
    pub fn drain(&mut self) {
        while let Ok(r) = self.rx.try_recv() {
            self.apply_result(r);
        }
    }

    /// `Topology.SelectServer(ctx, selector)` with `serverSelectionTimeout` (zero: none):
    /// the selected server's description, or Go's error.
    pub fn select(&mut self, sel: &Selector, timeout: Duration) -> Result<ServerDesc> {
        // selectServerFromDescription: the load balancer is always selectable.
        self.log_selection(Level::Debug, "Server selection started", Vec::new());
        if self.desc.kind == TopologyKind::LoadBalanced
            && let Some(lb) = self.desc.servers.first()
        {
            let lb = lb.clone();
            self.log_selection_succeeded(&lb.addr);
            return Ok(lb);
        }
        let start = Instant::now();
        let deadline = (!timeout.is_zero()).then(|| start + timeout);
        self.drain();
        // Go logs the wait once, after its first pass over the current description
        // (selectServerFromSubscription then loops without logging).
        let mut fresh = true;
        loop {
            if let Some(e) = &self.desc.compatibility_err {
                return Err(Error::Go(e.clone()));
            }
            let suitable = sel
                .suitable(&self.desc)
                .map_err(|e| match self.desc.text() {
                    Ok(t) => Error::Go(format!(
                        "server selection error: {e}, current topology: {{ {t} }}"
                    )),
                    Err(u) => u,
                })?;
            if !suitable.is_empty() {
                let s = pick(&suitable).clone();
                self.log_selection_succeeded(&s.addr);
                return Ok(s);
            }
            if fresh {
                fresh = false;
                let remaining = timeout.as_millis() as i64 - start.elapsed().as_millis() as i64;
                self.log_selection(
                    Level::Info,
                    "Waiting for suitable server to become available",
                    vec![("remainingTimeMS", V::I(remaining))],
                );
            }
            // A check ended in another crate's Unsupported answer or a recorded Go crash:
            // passed on at once.
            if let Some(u) = self.desc.servers.iter().find_map(|s| match &s.last_error {
                Some(LastError::Abort(u)) => Some(u.clone()),
                _ => None,
            }) {
                return Err(Error::Unsupported(u));
            }
            // No suitable server: ask the monitors for an immediate check, then wait for
            // the next description or the timeout.
            let next = self.check_due();
            let now = Instant::now();
            if let Some(d) = deadline
                && now >= d
            {
                return Err(self.timeout_error());
            }
            let mut wait = Duration::from_millis(50);
            if let Some(n) = next {
                // Wake at the tick itself (Go's monitor checks on it).
                wait = n
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1));
            }
            if self.in_flight.is_empty() && next.is_none() {
                wait = MIN_HEARTBEAT;
            }
            if let Some(d) = deadline {
                wait = wait.min(d.saturating_duration_since(now));
            }
            match self.rx.recv_timeout(wait) {
                Ok(r) => {
                    self.apply_result(r);
                    self.drain();
                    self.check_due();
                }
                Err(_) => {
                    self.check_due();
                }
            }
        }
    }

    fn timeout_error(&self) -> Error {
        match self.desc.text() {
            Ok(t) => Error::Go(format!(
                "server selection error: server selection timeout, current topology: {{ {t} }}"
            )),
            Err(u) => u,
        }
    }

    /// `Server.RequestImmediateCheck`: check every server now (held back by
    /// `minHeartbeatInterval` since its last check, as Go's monitor is).
    pub fn request_immediate_check(&mut self) {
        self.check_due();
    }

    /// Mark a server Unknown after a failed application connection (SDAM error handling).
    pub fn mark_unknown(&mut self, addr: &str, err: LastError) {
        self.mark_unknown_tv(addr, err, None);
    }

    /// `NewServerFromError(addr, err, topologyVersion)` applied to the topology.
    pub fn mark_unknown_tv(
        &mut self,
        addr: &str,
        err: LastError,
        tv: Option<crate::wire::TopologyVersion>,
    ) {
        // Server.updateDescription does nothing in load balanced mode.
        if self.desc.kind == TopologyKind::LoadBalanced {
            return;
        }
        let mut d = ServerDesc::unknown(addr, Some(err));
        d.topology_version = tv;
        d.canonical_addr = String::new();
        self.apply_logged(d);
    }
}

/// `pick2` + fewer operations: a random suitable server (Go picks randomly too).
fn pick<'a>(s: &[&'a ServerDesc]) -> &'a ServerDesc {
    if s.len() == 1 {
        return s[0];
    }
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    let i = usize::try_from(u64::from_le_bytes(b) % s.len() as u64).unwrap_or(0);
    s.get(i).copied().unwrap_or(s[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(pairs: &[(&str, Bson)]) -> Document {
        let mut d = Document::new();
        for (k, v) in pairs {
            d.push(k, v.clone());
        }
        d
    }

    fn strs(v: &[&str]) -> Bson {
        let mut a = Document::new();
        for (i, s) in v.iter().enumerate() {
            a.push(&i.to_string(), crate::bson::go_str(s));
        }
        Bson::Array(a)
    }

    fn topo(seeds: &[&str], rs: Option<&str>) -> TopologyDesc {
        TopologyDesc {
            kind: if rs.is_some() {
                TopologyKind::ReplicaSetNoPrimary
            } else {
                TopologyKind::Unknown
            },
            servers: seeds.iter().map(|s| ServerDesc::unknown(s, None)).collect(),
            set_name: rs.unwrap_or_default().to_string(),
            max_election_id: [0; 12],
            max_set_version: 0,
            compatibility_err: None,
            session_timeout_minutes: None,
        }
    }

    #[test]
    fn standalone_and_rs_discovery() {
        let mut t = topo(&["localhost:27017"], None);
        t.apply(ServerDesc::from_hello(
            "localhost:27017",
            &hello(&[
                ("ismaster", Bson::Boolean(true)),
                ("maxWireVersion", Bson::Int32(9)),
                ("ok", Bson::Double(1.0)),
            ]),
        ));
        assert_eq!(t.kind, TopologyKind::Single);
        assert_eq!(t.servers[0].kind, ServerKind::Standalone);

        let mut t = topo(&["localhost:27042"], None);
        let sec = ServerDesc::from_hello(
            "localhost:27042",
            &hello(&[
                ("hosts", strs(&["localhost:27041", "localhost:27042"])),
                ("arbiters", strs(&["localhost:27043"])),
                ("setName", Bson::String(b"rs0".to_vec())),
                ("secondary", Bson::Boolean(true)),
                ("me", Bson::String(b"localhost:27042".to_vec())),
                ("maxWireVersion", Bson::Int32(9)),
                ("ok", Bson::Double(1.0)),
            ]),
        );
        t.apply(sec);
        assert_eq!(t.kind, TopologyKind::ReplicaSetNoPrimary);
        let addrs: Vec<_> = t.servers.iter().map(|s| s.addr.as_str()).collect();
        assert_eq!(
            addrs,
            vec!["localhost:27042", "localhost:27041", "localhost:27043"]
        );
        assert_eq!(
            t.text().unwrap(),
            "Type: ReplicaSetNoPrimary, Servers: [{ Addr: localhost:27042, Type: RSSecondary }, { Addr: localhost:27041, Type: Unknown }, { Addr: localhost:27043, Type: Unknown }, ]"
        );
    }

    #[test]
    fn wrong_set_name_removes() {
        let mut t = topo(&["localhost:27041"], Some("rs1"));
        t.apply(ServerDesc::from_hello(
            "localhost:27041",
            &hello(&[
                ("ismaster", Bson::Boolean(true)),
                ("setName", Bson::String(b"rs0".to_vec())),
                ("hosts", strs(&["localhost:27041"])),
                ("maxWireVersion", Bson::Int32(9)),
                ("ok", Bson::Double(1.0)),
            ]),
        ));
        assert_eq!(
            t.text().unwrap(),
            "Type: ReplicaSetNoPrimary, Servers: [] }".trim_end_matches(" }")
        );
    }

    #[test]
    fn canonical_addresses() {
        assert_eq!(canonicalize("LocalHost"), "localhost:27017");
        assert_eq!(canonicalize("h:1"), "h:1");
        assert_eq!(canonicalize("[::1]"), "[::1]:27017");
    }
}
