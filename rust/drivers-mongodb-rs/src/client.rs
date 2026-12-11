//! `mongo.Client` for what tbls does with it: `mongo.Connect(ctx, ApplyURI(uri))`,
//! `Ping(readpref.Primary())`, read operations with server selection, implicit sessions,
//! cluster time gossip and `$readPreference`, cursors, and `Disconnect` (`endSessions`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use awscore::env::Env;
use schema_rs::{Error, Result};

use crate::auth;
use crate::awscreds::AwsHttp;
use crate::bson::{Bson, Document};
use crate::options::{self, ClientOptions, Mechanism};
use crate::readpref::{Mode, ReadPref};
use crate::srv;
use crate::topology::{
    CheckOptions, LastError, Selector, ServerDesc, ServerKind, Topology, TopologyKind,
};
use crate::wire::{self, CmdResult, CommandError, Conn};

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// How close timeoutMS and serverSelectionTimeoutMS may expire before the race is declined.
const CSOT_RACE: Duration = Duration::from_millis(100);

/// `ServerSelectionError` with `ErrServerSelectionTimeout`, up to the topology.
const SELECTION_TIMEOUT: &str = "server selection error: server selection timeout, ";

/// Error codes mongo-go-driver retries a read on (`driver.RetryableCodes`).
const RETRYABLE_CODES: &[i32] = &[
    11600, 11602, 10107, 13435, 13436, 189, 91, 7, 6, 89, 9001, 262,
];

/// `Error.NotPrimary`.
fn not_primary(e: &CommandError) -> bool {
    [10107, 13435, 10058].contains(&e.code) || (e.code == 0 && e.message.contains("not master"))
}

/// `Error.NodeIsRecovering`.
fn node_is_recovering(e: &CommandError) -> bool {
    [11600, 11602, 13436, 189, 91].contains(&e.code)
        || (e.code == 0 && e.message.contains("node is recovering"))
}

/// `Error.NodeIsShuttingDown`.
fn node_is_shutting_down(e: &CommandError) -> bool {
    [11600, 91].contains(&e.code) || (e.code == 0 && e.message.contains("node is shutting down"))
}

/// An application connection and the description its handshake gave.
struct AppConn {
    conn: Conn,
    desc: ServerDesc,
}

/// One read operation (`driver.Operation` as the mongo package configures it).
pub struct Op<'a> {
    pub db: &'a str,
    pub cmd: Document,
    /// The selector's read preference.
    pub select: ReadPref,
    /// `Operation.ReadPreference` (the `$readPreference` source); `None`: not set.
    pub wire_read_pref: Option<ReadPref>,
    /// The operation takes the client's read concern (count, aggregate).
    pub read_concern: bool,
}

/// A connected client.
pub struct Client {
    opts: ClientOptions,
    mech: Option<Mechanism>,
    topo: Topology,
    conns: HashMap<String, AppConn>,
    /// The implicit session's id (one server session, reused LIFO by every operation).
    lsid: [u8; 16],
    session_used: bool,
    dialer: gonet::Dialer,
    /// The environment and HTTP client of the MONGODB-AWS credential providers.
    aws_http: Arc<AwsHttp>,
    /// `timeoutMS` (client-side operation timeout): the running operation's deadline
    /// (`csot.MakeTimeoutContext` in `Operation.Execute`; `None` inside: timeoutMS=0).
    csot: Option<Option<Instant>>,
    /// The running command gets a CSOT `maxTimeMS` (not getMore, auth or endSessions).
    csot_max_time: bool,
}

/// `crypto/rand.Read`. Go 1.24+ cannot fail there: its runtime dies (`fatal error:
/// crypto/rand: failed to read random data ...`, exit 2) when the OS refuses randomness; the
/// port reports the same text as an error (exit 1; godiag has no fatal-error form), as
/// drivers-spanner-rs does.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| {
        Error::Go(format!(
            "crypto/rand: failed to read random data (see https://go.dev/issue/66821): {e}"
        ))
    })?;
    Ok(b)
}

/// Environment the Go driver reacts to in ways this port does not reproduce:
/// mongo-go-driver's logger (`internal/logger`, user-configurable logging). The topology's
/// logger (`x/mongo/driver/topology.newLogger`) is created on every connect, whatever the
/// component variables: a `MONGODB_LOG_PATH` that names a file (not `stderr`/`stdout`, any
/// case) is opened with `O_APPEND|O_CREATE|O_RDWR` (created empty, or `error creating
/// logger: unable to open log file: ...`): declined. The client's logger exists only when a
/// component variable (`MONGODB_LOG_ALL`, `_COMMAND`, `_TOPOLOGY`, `_SERVER_SELECTION`,
/// `_CONNECTION`) is non-empty; a level is `ParseLevel` of the value (`MONGODB_LOG_ALL`
/// overrides the others), unknown values are `off`. With every level off nothing is logged
/// and the run is identical. Any level on: Go writes JSON events from its monitoring
/// goroutines (topology, heartbeats, pool, commands with timing) whose order and values are
/// not reproduced: declined.
fn check_environment() -> Result<()> {
    const COMPONENTS: [&str; 5] = [
        "MONGODB_LOG_ALL",
        "MONGODB_LOG_COMMAND",
        "MONGODB_LOG_TOPOLOGY",
        "MONGODB_LOG_SERVER_SELECTION",
        "MONGODB_LOG_CONNECTION",
    ];
    let var = |k: &str| std::env::var_os(k).unwrap_or_default();
    let path = var("MONGODB_LOG_PATH").to_string_lossy().to_lowercase();
    if !path.is_empty() && path != "stderr" && path != "stdout" {
        return Err(unsupported(
            "MONGODB_LOG_PATH names a file (mongo-go-driver opens or creates it)",
        ));
    }
    if COMPONENTS.iter().all(|k| var(k).is_empty()) {
        return Ok(());
    }
    // logger.ParseLevel: off, or one of the level literals (case-insensitive).
    let on = |v: &std::ffi::OsStr| {
        let v = v.to_string_lossy();
        [
            "emergency",
            "alert",
            "critical",
            "error",
            "warning",
            "notice",
            "info",
            "debug",
            "trace",
        ]
        .iter()
        .any(|l| v.eq_ignore_ascii_case(l))
    };
    let all = var("MONGODB_LOG_ALL");
    let enabled = if all.is_empty() {
        COMPONENTS.iter().any(|k| on(&var(k)))
    } else {
        on(&all)
    };
    if enabled {
        return Err(unsupported(
            "MONGODB_LOG_* enables mongo-go-driver's logger (JSON events from its monitoring goroutines on stderr)",
        ));
    }
    Ok(())
}

fn handshake_err(e: Error) -> Error {
    match e {
        Error::Go(s) => Error::Go(format!(
            "connection() error occurred during connection handshake: {s}"
        )),
        u => u,
    }
}

impl Client {
    /// `mongo.Connect(ctx, options.Client().ApplyURI(uri))` with the system's DNS.
    pub fn connect(uri: &str) -> Result<Client> {
        Client::connect_with(uri, &srv::Resolver::system())
    }

    /// `mongo.Connect` with a given DNS resolver (tests).
    pub fn connect_with(uri: &str, dns: &srv::Resolver) -> Result<Client> {
        Client::connect_env(uri, dns, Env::process(&[]))
    }

    /// `mongo.Connect` with a given DNS resolver and the environment Go's `os.Getenv` sees in
    /// the MONGODB-AWS credential providers (the process environment plus what earlier
    /// `datasource` calls `os.Setenv`, or a fixed one in tests).
    pub fn connect_env(uri: &str, dns: &srv::Resolver, env: Env) -> Result<Client> {
        check_environment()?;
        let (mut opts, mech) = options::new_client(uri, dns)?;
        let aws_http = AwsHttp::new(env);
        if let Some(t) = opts.tls.as_mut() {
            t.ocsp = Some(crate::ocsp::State::new(aws_http.clone()));
        }
        if opts.cs.srv {
            // topology.New parses the URI again (a second round of DNS lookups).
            uri_reparse(uri, dns)?;
        }
        let check = CheckOptions {
            dialer: dns.dialer(),
            connect_timeout: opts.connect_timeout,
            heartbeat_interval: opts.heartbeat_interval,
            tls: opts.tls.clone(),
            app_name: opts.app_name.clone(),
            compressors: opts.compressors.clone(),
        };
        let topo = Topology::new(
            &opts.hosts,
            opts.replica_set.as_deref(),
            opts.direct == Some(true),
            opts.load_balanced,
            check,
        );
        let mut uuid = random_bytes::<16>()?;
        uuid[6] = (uuid[6] & 0x0f) | 0x40;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        Ok(Client {
            opts,
            mech,
            topo,
            conns: HashMap::new(),
            lsid: uuid,
            session_used: false,
            dialer: dns.dialer(),
            aws_http,
            csot: None,
            csot_max_time: false,
        })
    }

    /// The session id as server messages print it (`UUID("...")` text).
    pub fn lsid_text(&self) -> String {
        let h: String = self.lsid.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    /// The client's read preference.
    pub fn read_preference(&self) -> &ReadPref {
        &self.opts.read_preference
    }

    fn selector(&self, rp: &ReadPref) -> Selector {
        Selector {
            read_pref: rp.clone(),
            latency: self.opts.local_threshold,
        }
    }

    /// Select a server for `rp`.
    fn select(&mut self, rp: &ReadPref) -> Result<ServerDesc> {
        let sel = self.selector(rp);
        let sst = self.opts.server_selection_timeout;
        // Under timeoutMS, Topology.SelectServer races the operation context's deadline
        // ("context deadline exceeded") against the serverSelectionTimeout timer.
        let Some(Some(deadline)) = self.csot else {
            return self.topo.select(&sel, sst);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if sst.is_zero() || remaining < sst {
            let close = !sst.is_zero() && sst - remaining < CSOT_RACE;
            return match self
                .topo
                .select(&sel, remaining.max(Duration::from_nanos(1)))
            {
                Err(Error::Go(t)) if t.starts_with(SELECTION_TIMEOUT) => {
                    if close {
                        return Err(unsupported(
                            "timeoutMS and serverSelectionTimeoutMS expire together (Go races them)",
                        ));
                    }
                    Err(Error::Go(format!(
                        "server selection error: context deadline exceeded, {}",
                        &t[SELECTION_TIMEOUT.len()..]
                    )))
                }
                r => r,
            };
        }
        match self.topo.select(&sel, sst) {
            Err(Error::Go(t))
                if t.starts_with(SELECTION_TIMEOUT) && remaining - sst < CSOT_RACE =>
            {
                Err(unsupported(
                    "timeoutMS and serverSelectionTimeoutMS expire together (Go races them)",
                ))
            }
            r => r,
        }
    }

    /// Server selection for a retry: `None` when it fails in any way Go would report (the
    /// caller then returns the previous error, so the selection text does not matter).
    fn select_for_retry(&mut self, rp: &ReadPref) -> Result<Option<ServerDesc>> {
        match self.select(rp) {
            Ok(s) => Ok(Some(s)),
            Err(Error::Go(_)) => Ok(None),
            Err(Error::Unsupported(u)) if u.contains("expire together") => Ok(None),
            Err(u) => Err(u),
        }
    }

    /// Start an operation (`Operation.Execute`): its CSOT deadline when timeoutMS is set.
    fn start_op(&mut self, max_time: bool) {
        self.csot = self
            .opts
            .cs
            .timeout
            .map(|t| (!t.is_zero()).then(|| Instant::now() + t));
        self.csot_max_time = max_time;
    }

    fn end_op(&mut self) {
        self.csot = None;
        self.csot_max_time = false;
    }

    /// The deadline passed: whatever Go prints then holds timing (declined).
    fn check_deadline(&self) -> Result<()> {
        if let Some(Some(d)) = self.csot
            && Instant::now() >= d
        {
            return Err(unsupported(
                "the timeoutMS deadline passed (Go's texts then depend on where it expired)",
            ));
        }
        Ok(())
    }

    /// A pooled connection to `server`, created with the authentication handshake.
    fn conn(&mut self, server: &ServerDesc) -> Result<&mut AppConn> {
        if !self.conns.contains_key(&server.addr) {
            let c = self.new_conn(&server.addr)?;
            self.conns.insert(server.addr.clone(), c);
        }
        self.conns
            .get_mut(&server.addr)
            .ok_or_else(|| unsupported("connection pool lookup"))
    }

    /// `connection.connect`: dial, TLS, hello (with the speculative authentication), auth.
    fn new_conn(&mut self, addr: &str) -> Result<AppConn> {
        let r = self.new_conn_inner(addr);
        if r.is_err() {
            self.check_deadline()?;
        }
        r
    }

    fn new_conn_inner(&mut self, addr: &str) -> Result<AppConn> {
        // Under timeoutMS the dial and the handshake also end at the operation's deadline.
        let remaining = match self.csot {
            Some(Some(d)) => Some(
                d.saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ),
            _ => None,
        };
        let min = |a: Option<Duration>| match (a, remaining) {
            (Some(a), Some(r)) => Some(a.min(r)),
            (a, r) => a.or(r),
        };
        let connect_timeout = match remaining {
            Some(r) if self.opts.connect_timeout.is_zero() || r < self.opts.connect_timeout => r,
            _ => self.opts.connect_timeout,
        };
        let stream = match wire::dial(&self.dialer, addr, connect_timeout, self.opts.tls.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                if let Error::Go(t) = &e {
                    self.topo.mark_unknown(addr, LastError::Go(t.clone()));
                }
                return Err(handshake_err(e));
            }
        };
        let mut conn = Conn::new(stream, addr);
        conn.set_timeouts(min(self.opts.socket_timeout));
        let cred = self.opts.auth.clone();
        let mut spec = None;
        let mut spec_doc = None;
        let mut dbuser = None;
        if let (Some(cred), Some(mech)) = (&cred, self.mech) {
            if mech == Mechanism::Default {
                dbuser = Some(format!("{}.{}", cred.source, cred.username));
            }
            if let Some((d, s)) = auth::speculative(mech, cred)? {
                spec_doc = Some(d);
                spec = Some(s);
            }
        }
        let lb = self.opts.load_balanced;
        let mut hello = wire::hello_command(
            &self.opts.app_name,
            &self.opts.compressors,
            dbuser.as_deref(),
            spec_doc,
            lb,
        )?;
        let reply = if lb {
            // An OP_MSG Operation on a SingleConnectionDeployment (kind Single, server
            // Unknown): `$db` and the Single topology's primaryPreferred read preference.
            hello.push("$db", Bson::String(b"admin".to_vec()));
            hello.push(
                "$readPreference",
                Bson::Document(
                    Document::new().with("mode", Bson::String(b"primaryPreferred".to_vec())),
                ),
            );
            conn.msg_command(&hello)?
        } else {
            conn.legacy_command(&hello)?
        };
        let reply = match wire::check_ok(reply) {
            Ok(r) => r,
            Err(e) => {
                return Err(unsupported(format!(
                    "the handshake hello failed ({e}); Go's wrapping differs by authenticator"
                )));
            }
        };
        self.topo.advance_cluster_time(reply.get("$clusterTime"));
        let desc = ServerDesc::from_hello(addr, &reply);
        if let Some(LastError::Unsupported(u) | LastError::Go(u)) = &desc.last_error {
            return Err(unsupported(format!("handshake reply: {u}")));
        }
        if lb && !desc.service_id {
            return Err(handshake_err(Error::Go(
                "driver attempted to initialize in load balancing mode, but the server does not support this mode".into(),
            )));
        }
        // Negotiated here; Go sets it after the authentication steps, which are never
        // compressed (canCompress).
        let compressor = crate::compress::negotiate(
            &self.opts.compressors,
            &desc.compression,
            self.opts.zlib_level,
        );
        if let (Some(cred), Some(mech)) = (&cred, self.mech)
            && desc.kind != ServerKind::RsArbiter
        {
            let spec_reply = match reply.get("speculativeAuthenticate") {
                Some(Bson::Document(d)) => Some(d.clone()),
                _ => None,
            };
            let mechs: Option<Vec<String>> = match reply.get("saslSupportedMechs") {
                None => None,
                Some(Bson::Array(a)) => Some(
                    a.values()
                        .map(|v| match v {
                            Bson::String(s) => Ok(String::from_utf8_lossy(s).into_owned()),
                            _ => Err(unsupported(
                                "a saslSupportedMechs entry that is not a string",
                            )),
                        })
                        .collect::<Result<Vec<_>>>()?,
                ),
                Some(_) => return Err(unsupported("saslSupportedMechs that is not an array")),
            };
            let wire_ok = desc.wire.is_some_and(|w| w.1 >= 6);
            let topo = &mut self.topo;
            let mut send = |db: &str, mut cmd: Document| -> Result<CmdResult> {
                if wire_ok && let Some(ct) = &topo.cluster_time {
                    cmd.push("$clusterTime", ct.clone());
                }
                cmd.push("$db", crate::bson::go_str(db));
                let r = conn.msg_command(&cmd)?;
                topo.advance_cluster_time(r.get("$clusterTime"));
                Ok(wire::check_ok(r))
            };
            auth::authenticate(
                &mut send,
                mech,
                cred,
                spec,
                spec_reply.as_ref(),
                mechs.as_deref(),
                &self.aws_http,
            )
            .map_err(|e| {
                handshake_err(match e {
                    Error::Go(s) => Error::Go(format!("auth error: {s}")),
                    u => u,
                })
            })?;
        }
        conn.compressor = compressor;
        conn.set_timeouts(self.opts.socket_timeout);
        Ok(AppConn { conn, desc })
    }

    /// Build and send an operation's command on `server` (`createMsgWireMessage`).
    fn send(
        &mut self,
        server: &ServerDesc,
        db: &str,
        mut cmd: Document,
        read_concern: bool,
        wire_rp: Option<&ReadPref>,
        omit_read_pref: bool,
    ) -> Result<CmdResult> {
        // The connection is checked out (and authenticated) before the command is built,
        // so the cluster time the handshake gossiped is already in the clock.
        self.conn(server)?;
        self.topo.drain();
        let kind = self.topo.desc.kind;
        let lb_desc = self.lb_conn_desc(server);
        let server = lb_desc.as_ref().unwrap_or(server);
        if read_concern && let Some(level) = &self.opts.read_concern_level {
            cmd.push(
                "readConcern",
                Bson::Document(
                    Document::new().with("level", crate::bson::go_str(level)),
                ),
            );
        }
        let sessions = server.wire.is_some_and(|w| w.1 >= 6);
        if sessions && server.session_timeout_minutes.is_some() {
            cmd.push(
                "lsid",
                Bson::Document(Document::new().with("id", Bson::Binary(4, self.lsid.to_vec()))),
            );
            self.session_used = true;
        }
        if sessions && let Some(ct) = &self.topo.cluster_time {
            cmd.push("$clusterTime", ct.clone());
        }
        // calculateMaxTimeMS: the remaining time, rounded up to the millisecond (the RTT
        // monitor's 90th percentile is not subtracted: it only runs for streaming monitors).
        let mut io_timeout = self.opts.socket_timeout;
        if let Some(Some(deadline)) = self.csot {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if self.csot_max_time {
                let ms = remaining.as_nanos().div_ceil(1_000_000);
                if ms == 0 {
                    return Err(unsupported(
                        "no time left for maxTimeMS (Go's text prints the remaining time)",
                    ));
                }
                cmd.push(
                    "maxTimeMS",
                    Bson::Int64(i64::try_from(ms).unwrap_or(i64::MAX)),
                );
            }
            io_timeout = Some(io_timeout.map_or(remaining, |t| t.min(remaining)));
        }
        cmd.push("$db", crate::bson::go_str(db));
        if !omit_read_pref && let Some(rp) = create_read_pref(kind, server.kind, wire_rp) {
            cmd.push("$readPreference", Bson::Document(rp));
        }
        let csot = self.csot.is_some();
        let socket_timeout = self.opts.socket_timeout;
        let c = self.conn(server)?;
        if csot {
            c.conn
                .set_timeouts(io_timeout.map(|t| t.max(Duration::from_millis(1))));
        }
        let reply = c.conn.msg_command(&cmd);
        if csot {
            c.conn.set_timeouts(socket_timeout);
        }
        let reply = reply?;
        self.topo.advance_cluster_time(reply.get("$clusterTime"));
        Ok(wire::check_ok(reply))
    }

    /// In load balanced mode an operation's server description is its connection's (the
    /// handshake reply; Go's `SelectedServer{Server: conn.Description()}`): the
    /// LoadBalancer entry of the topology has no wire versions or session timeout.
    fn lb_conn_desc(&self, server: &ServerDesc) -> Option<ServerDesc> {
        if self.topo.desc.kind != TopologyKind::LoadBalanced {
            return None;
        }
        self.conns.get(&server.addr).map(|c| c.desc.clone())
    }

    /// `Client.Ping(ctx, readpref.Primary())`.
    pub fn ping(&mut self) -> Result<()> {
        self.start_op(true);
        let r = self.ping_op();
        self.end_op();
        r
    }

    fn ping_op(&mut self) -> Result<()> {
        let server = self.select(&ReadPref::primary())?;
        let primary = ReadPref::primary();
        let r = self.send(
            &server,
            "admin",
            Document::new().with("ping", Bson::Int32(1)),
            false,
            Some(&primary),
            false,
        )?;
        match r {
            Ok(_) => Ok(()),
            Err(e) => {
                self.check_error_handling(&server, &e)?;
                self.process_error(&server, &e);
                Err(self.command_error(&e, false))
            }
        }
    }

    /// A server error as Go prints it (`(Name) message`; retryable reads were retried in
    /// [`Client::run`] already). A text that echoes the command holds the implicit session's
    /// random `lsid`: it is printed as the server sent it, as Go prints its own random id
    /// (D9, ADR-026; compatibility tests normalize only that id).
    pub fn command_error(&self, e: &CommandError, _retryable_read: bool) -> Error {
        Error::Go(e.to_string())
    }

    /// Run a read operation (`Operation.Execute` with `RetryOncePerCommand` when
    /// `retryReads` is on): its reply and the server it ran on. A retryable error
    /// (`Error.RetryableRead`) goes through the server's error handling and the command is
    /// sent once more on a newly selected server; when that selection fails, the first error
    /// is the answer.
    pub fn run(&mut self, op: Op<'_>) -> Result<(CmdResult, ServerDesc)> {
        self.start_op(true);
        let r = self.run_op(op);
        self.end_op();
        r
    }

    fn run_op(&mut self, op: Op<'_>) -> Result<(CmdResult, ServerDesc)> {
        let has = |e: &CommandError, l: &str| e.labels.iter().any(|x| x == l);
        let retryable =
            |e: &CommandError| has(e, "NetworkError") || RETRYABLE_CODES.contains(&e.code);
        // RetryOncePerCommand; under timeoutMS (a timeout context) until the deadline.
        let mut retries: i32 = if self.csot.is_some() { -1 } else { 1 };
        let mut prev_indefinite: Option<CommandError> = None;
        let mut server = self.select(&op.select)?;
        loop {
            let r = self.send(
                &server,
                op.db,
                op.cmd.clone(),
                op.read_concern,
                op.wire_read_pref.as_ref(),
                false,
            )?;
            let err = match r {
                Err(e) => e,
                ok => return Ok((ok, server)),
            };
            self.check_error_handling(&server, &err)?;
            self.process_error(&server, &err);
            if self.opts.retry_reads && retryable(&err) && retries != 0 {
                if self.topo.desc.kind == TopologyKind::Sharded && self.topo.desc.servers.len() > 1
                {
                    return Err(unsupported(format!(
                        "a retryable read error ({err}) in a sharded cluster with several routers: Go deprioritizes the failed one by description equality"
                    )));
                }
                // resetForRetry
                retries -= 1;
                if prev_indefinite.is_none()
                    || (!has(&err, "NoWritesPerformed") && has(&err, "RetryableWriteError"))
                {
                    prev_indefinite = Some(err.clone());
                }
                server = match self.select_for_retry(&op.select)? {
                    Some(s) => s,
                    // A failed selection on a retry gives back the previous error.
                    None => return Ok((Err(err), server)),
                };
                continue;
            }
            // The last error labelled NoWritesPerformed gives back the first indefinite one.
            if has(&err, "NoWritesPerformed") {
                return match prev_indefinite {
                    Some(e) => Ok((Err(e), server)),
                    None => Err(unsupported(format!(
                        "a NoWritesPerformed error on the first attempt ({err}): Go goes on with a nil error"
                    ))),
                };
            }
            return Ok((Err(err), server));
        }
    }

    /// Error handling paths of `Operation.Execute` / `Server.ProcessError` the port does
    /// not reproduce: reauthentication (391 with credentials) and comparing the topology
    /// version of a state change error with the server's (when both have one).
    fn check_error_handling(&self, server: &ServerDesc, e: &CommandError) -> Result<()> {
        if e.code == 391 && self.opts.auth.is_some() {
            return Err(unsupported(format!(
                "a ReauthenticationRequired error ({e}): Go reauthenticates and retries"
            )));
        }
        let described = |addr: &str| {
            self.topo
                .desc
                .servers
                .iter()
                .any(|s| s.addr == addr && s.topology_version)
                || self
                    .conns
                    .get(addr)
                    .is_some_and(|c| c.desc.topology_version)
        };
        if e.topology_version
            && (not_primary(e) || node_is_recovering(e))
            && (server.topology_version || described(&server.addr))
        {
            return Err(unsupported(format!(
                "a state change error with a topologyVersion ({e}): Go compares it with the server's"
            )));
        }
        Ok(())
    }

    /// `Server.ProcessError` for a command error: a "not primary" or "node is recovering"
    /// error marks the server Unknown with the error as its last error and asks its monitor
    /// for an immediate check; "node is shutting down" or a server older than 4.2 also clears
    /// its connection pool.
    fn process_error(&mut self, server: &ServerDesc, e: &CommandError) {
        if !(not_primary(e) || node_is_recovering(e)) {
            return;
        }
        // Load balanced: the description stays (updateDescription does nothing), there is no
        // monitor to wake; the pool is cleared for the connection's serviceId (one service
        // here) under the same conditions.
        let wire_max = self
            .conns
            .get(&server.addr)
            .and_then(|c| c.desc.wire)
            .map(|w| w.1);
        self.topo
            .mark_unknown(&server.addr, LastError::Go(e.to_string()));
        self.topo.request_immediate_check();
        if node_is_shutting_down(e) || wire_max.is_none_or(|m| m < 8) {
            self.conns.remove(&server.addr);
        }
    }

    /// A cursor-returning read drained like `cursor.All`: the documents in order, or the
    /// server error that stopped it.
    pub fn cursor(
        &mut self,
        op: Op<'_>,
    ) -> Result<std::result::Result<Vec<Document>, CommandError>> {
        let db = op.db.to_string();
        let (reply, server) = self.run(op)?;
        let reply = match reply {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let (mut id, ns, mut docs) = cursor_parts(&reply, "firstBatch")?;
        let coll = ns
            .split_once('.')
            .map(|(_, c)| c.to_string())
            .unwrap_or_default();
        while id != 0 {
            let get_more = Document::new()
                .with("getMore", Bson::Int64(id))
                .with("collection", crate::bson::go_str(&coll));
            // getMore: its own operation context, without a CSOT maxTimeMS.
            self.start_op(false);
            let r = self.send(&server, &db, get_more, false, None, true);
            self.end_op();
            let reply = match r? {
                Ok(r) => r,
                Err(e) => return Ok(Err(e)),
            };
            let (next_id, _, batch) = cursor_parts(&reply, "nextBatch")?;
            id = next_id;
            docs.extend(batch);
        }
        Ok(Ok(docs))
    }

    /// `Client.Disconnect`: `endSessions` for the pooled session on a primary-preferred
    /// server (errors are ignored, as in Go).
    pub fn disconnect(&mut self) {
        if !self.session_used {
            return;
        }
        let Ok(server) = self.select(&ReadPref::primary_preferred()) else {
            return;
        };
        if self.conn(&server).is_err() {
            return;
        }
        let lb_desc = self.lb_conn_desc(&server);
        let server = lb_desc.unwrap_or(server);
        let ids = Document::new().with(
            "0",
            Bson::Document(Document::new().with("id", Bson::Binary(4, self.lsid.to_vec()))),
        );
        let mut cmd = Document::new().with("endSessions", Bson::Array(ids));
        if server.wire.is_some_and(|w| w.1 >= 6)
            && let Some(ct) = &self.topo.cluster_time
        {
            cmd.push("$clusterTime", ct.clone());
        }
        cmd.push("$db", Bson::String(b"admin".to_vec()));
        if let Some(rp) = create_read_pref(self.topo.desc.kind, server.kind, None) {
            cmd.push("$readPreference", Bson::Document(rp));
        }
        if let Ok(c) = self.conn(&server) {
            let _ = c.conn.msg_command(&cmd);
        }
    }
}

/// `topology.New` parses the URI again for `mongodb+srv` (its DNS lookups run twice).
fn uri_reparse(uri: &str, dns: &srv::Resolver) -> Result<()> {
    crate::uri::parse_only(uri, dns).map(|_| ())
}

/// `Operation.createReadPref` for OP_MSG.
pub fn create_read_pref(
    topo: TopologyKind,
    server: ServerKind,
    rp: Option<&ReadPref>,
) -> Option<Document> {
    if server == ServerKind::Standalone {
        return None;
    }
    let single = topo == TopologyKind::Single && server != ServerKind::Mongos;
    let mode = |m: &str| Document::new().with("mode", crate::bson::go_str(m));
    let Some(rp) = rp else {
        return single.then(|| mode("primaryPreferred"));
    };
    let mut doc = match rp.mode {
        Mode::Primary => {
            if server == ServerKind::Mongos {
                return None;
            }
            return single.then(|| mode("primaryPreferred"));
        }
        Mode::PrimaryPreferred => mode("primaryPreferred"),
        Mode::SecondaryPreferred => mode("secondaryPreferred"),
        Mode::Secondary => mode("secondary"),
        Mode::Nearest => mode("nearest"),
    };
    rp.append_options(&mut doc);
    Some(doc)
}

fn unsupported_reply(field: &str) -> Error {
    Error::Unsupported(format!("unexpected MongoDB reply: missing or odd {field}"))
}

fn cursor_parts(reply: &Document, batch: &str) -> Result<(i64, String, Vec<Document>)> {
    let Some(Bson::Document(c)) = reply.get("cursor") else {
        return Err(unsupported_reply("cursor"));
    };
    let id = match c.get("id") {
        Some(Bson::Int64(i)) => *i,
        Some(Bson::Int32(i)) => i64::from(*i),
        _ => return Err(unsupported_reply("cursor.id")),
    };
    let ns = match c.get("ns") {
        Some(Bson::String(s)) => String::from_utf8_lossy(s).into_owned(),
        _ => return Err(unsupported_reply("cursor.ns")),
    };
    let Some(Bson::Array(a)) = c.get(batch) else {
        return Err(unsupported_reply(batch));
    };
    let mut docs = Vec::new();
    for v in a.values() {
        match v {
            Bson::Document(d) => docs.push(d.clone()),
            _ => return Err(unsupported_reply("a cursor batch element")),
        }
    }
    Ok((id, ns, docs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn read_pref_documents() {
        let sp = ReadPref {
            mode: Mode::SecondaryPreferred,
            tag_sets: vec![vec![("dc".into(), "east".into())], vec![]],
            max_staleness: Some(Duration::from_secs(120)),
        };
        assert_eq!(
            create_read_pref(TopologyKind::Single, ServerKind::Standalone, Some(&sp)),
            None
        );
        assert_eq!(
            create_read_pref(TopologyKind::Single, ServerKind::RsSecondary, None),
            Some(Document::new().with("mode", Bson::String(b"primaryPreferred".to_vec())))
        );
        assert_eq!(
            create_read_pref(
                TopologyKind::ReplicaSetWithPrimary,
                ServerKind::RsPrimary,
                Some(&ReadPref::primary())
            ),
            None
        );
        let d = create_read_pref(
            TopologyKind::ReplicaSetWithPrimary,
            ServerKind::RsSecondary,
            Some(&sp),
        )
        .unwrap();
        let keys: Vec<_> =
            d.0.iter()
                .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
                .collect();
        assert_eq!(keys, vec!["mode", "tags", "maxStalenessSeconds"]);
    }
}
