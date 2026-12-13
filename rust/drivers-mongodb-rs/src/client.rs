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
    /// The server a retry deprioritizes (sharded clusters).
    deprioritized: Option<ServerDesc>,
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
            deprioritized: None,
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
            deprioritized: self.deprioritized.clone(),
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
        // Go races the two timers; the port lets the earlier one decide (the deadline on a
        // tie), deterministically.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if sst.is_zero() || remaining <= sst {
            return match self
                .topo
                .select(&sel, remaining.max(Duration::from_nanos(1)))
            {
                Err(Error::Go(t)) if t.starts_with(SELECTION_TIMEOUT) => Err(Error::Go(format!(
                    "server selection error: context deadline exceeded, {}",
                    &t[SELECTION_TIMEOUT.len()..]
                ))),
                r => r,
            };
        }
        self.topo.select(&sel, sst)
    }

    /// Server selection for a retry: `None` when it fails in any way Go would report (the
    /// caller then returns the previous error, so the selection text does not matter).
    fn select_for_retry(&mut self, rp: &ReadPref) -> Result<Option<ServerDesc>> {
        match self.select(rp) {
            Ok(s) => Ok(Some(s)),
            Err(Error::Go(_)) => Ok(None),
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

    /// A pooled connection to `server`, created with the authentication handshake.
    fn conn(&mut self, server: &ServerDesc) -> Result<&mut AppConn> {
        let c = match self.conns.remove(&server.addr) {
            Some(c) => c,
            None => self.new_conn(&server.addr)?,
        };
        Ok(self.conns.entry(server.addr.clone()).or_insert(c))
    }

    /// `connection.connect`: dial, TLS, hello (with the speculative authentication), auth.
    /// Under timeoutMS an expired deadline shows in the error of the step it cut short (the
    /// socket's `context deadline exceeded: ... i/o timeout`, the dial's `i/o timeout`).
    fn new_conn(&mut self, addr: &str) -> Result<AppConn> {
        self.new_conn_inner(addr)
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
            conn.msg_command(&hello)
        } else {
            conn.legacy_command(&hello)
        };
        // authHandshaker.GetHandshakeInformation wraps the hello's error as
        // `handshake failure: <err>` when credentials are set (no wrapper otherwise); the
        // operation's error is a driver.Error: a server error prints `(Name) msg` (or ` msg`
        // without a name), a network error ` <text>: <text>` (its message and the wrapped
        // connection error).
        let auth_wrap = |t: String| -> Error {
            handshake_err(Error::Go(if cred.is_some() {
                format!("handshake failure: {t}")
            } else {
                t
            }))
        };
        let reply = match reply {
            Ok(r) => r,
            Err(Error::Go(t)) => {
                let t = if conn.network_error {
                    format!(" {t}: {t}")
                } else {
                    t
                };
                return Err(auth_wrap(t));
            }
            Err(u) => return Err(u),
        };
        self.topo.advance_cluster_time(reply.get("$clusterTime"));
        let reply = match wire::check_ok(reply) {
            Ok(r) => r,
            Err(e) => {
                let t = if e.code_name.is_empty() {
                    format!(" {}", e.message)
                } else {
                    format!("({}) {}", e.code_name, e.message)
                };
                return Err(auth_wrap(t));
            }
        };
        // description.NewServer: a field of the wrong type stops the parse and is kept as
        // the description's LastError, which the handshake does not check: the connection
        // goes on with the fields read so far.
        let desc = ServerDesc::from_hello(addr, &reply);
        // `maxMessageSizeBytes` bounds the replies read on this connection from now on.
        if let Some(Bson::Int32(m)) = reply.get("maxMessageSizeBytes") {
            conn.max_message_size = *m as u32;
        }
        // bsonutil.StringSliceFromRawValue on `saslSupportedMechs` (authHandshaker only).
        let mechs: Option<Vec<String>> = match (&cred, reply.get("saslSupportedMechs")) {
            (Some(_), Some(Bson::Array(a))) => Some(
                a.values()
                    .map(|v| match v {
                        Bson::String(s) => Ok(String::from_utf8_lossy(s).into_owned()),
                        other => Err(auth_wrap(format!(
                            "expected 'saslSupportedMechs' to be an array of strings, but found a BSON {}",
                            crate::bson::type_name(other)
                        ))),
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
            (Some(_), Some(other)) => {
                return Err(auth_wrap(format!(
                    "expected 'saslSupportedMechs' to be an array but it's a BSON {}",
                    crate::bson::type_name(other)
                )));
            }
            _ => None,
        };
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
                // calculateMaxTimeMS with an RTT monitor that has no samples (Go measures
                // the 90th percentile only for streaming monitors): the remaining time
                // rounded up to the millisecond; omitted above MaxInt32.
                let left = deadline.checked_duration_since(Instant::now());
                let ms = left.map_or(0, |r| r.as_nanos().div_ceil(1_000_000));
                if ms == 0 {
                    let nanos = match left {
                        Some(r) => r.as_nanos() as i128,
                        None => -(Instant::now().duration_since(deadline).as_nanos() as i128),
                    };
                    return Err(Error::Go(format!(
                        "negative maxTimeMS: remaining time {} until context deadline is less than 90th percentile network round-trip time (network round-trip time stats: avg: 0s, min: 0s, 90th pct: 0s, stddev: 0s): operation not sent to server, as Timeout would be exceeded: context deadline exceeded",
                        crate::gostr::duration_string(nanos)
                    )));
                }
                if ms <= i32::MAX as u128 {
                    cmd.push("maxTimeMS", Bson::Int64(ms as i64));
                }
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
        c.conn.context_deadline = csot
            && io_timeout.is_some()
            && socket_timeout.is_none_or(|t| io_timeout.is_some_and(|i| i < t));
        let reply = c.conn.msg_command(&cmd);
        if csot {
            c.conn.set_timeouts(socket_timeout);
        }
        let reply = match reply {
            Ok(r) => r,
            // Operation.networkError: a NetworkError-labelled error carrying the
            // connection's error text.
            Err(Error::Go(t)) if c.conn.network_error => {
                return Ok(Err(CommandError::network(t)));
            }
            Err(e) => return Err(e),
        };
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
            let mut err = match r {
                Err(e) => e,
                ok => return Ok((ok, server)),
            };
            // ReauthenticationRequired with credentials: Authenticator.Reauth, then the
            // command again (on the same server and connection).
            if err.code == 391
                && let (Some(_), Some(mech)) = (&self.opts.auth, self.mech)
            {
                self.reauthenticate(&server, mech)?;
                retries -= 1;
                if prev_indefinite.is_none()
                    || (!has(&err, "NoWritesPerformed") && has(&err, "RetryableWriteError"))
                {
                    prev_indefinite = Some(err.clone());
                }
                continue;
            }
            self.process_error(&server, &err);
            if self.opts.retry_reads && retryable(&err) && retries != 0 {
                // resetForRetry
                retries -= 1;
                if prev_indefinite.is_none()
                    || (!has(&err, "NoWritesPerformed") && has(&err, "RetryableWriteError"))
                {
                    prev_indefinite = Some(err.clone());
                }
                // In a sharded cluster the failed router is deprioritized (its
                // connection's description; the server's own when the connection is gone).
                let dp = (self.topo.desc.kind == TopologyKind::Sharded).then(|| {
                    self.conns
                        .get(&server.addr)
                        .map_or_else(|| server.clone(), |c| c.desc.clone())
                });
                self.deprioritized = dp;
                let next = self.select_for_retry(&op.select);
                self.deprioritized = None;
                server = match next? {
                    Some(s) => s,
                    // A failed selection on a retry gives back the previous error.
                    None => return Ok((Err(err), server)),
                };
                continue;
            }
            // The last error labelled NoWritesPerformed gives back the first indefinite one;
            // without one Go goes on with no error and processes the reply as a result.
            if has(&err, "NoWritesPerformed") {
                match prev_indefinite.take() {
                    Some(e) => err = e,
                    None => {
                        let reply = err.reply.clone().unwrap_or_default();
                        return Ok((Ok(reply), server));
                    }
                }
            }
            return Ok((Err(err), server));
        }
    }

    /// `Authenticator.Reauth` after a ReauthenticationRequired (391) error: MONGODB-OIDC
    /// authenticates the connection again (a fresh token); every other mechanism answers
    /// that it cannot, which ends the operation.
    fn reauthenticate(&mut self, server: &ServerDesc, mech: Mechanism) -> Result<()> {
        let text = match mech {
            Mechanism::Oidc => {
                let cred = self.opts.auth.clone().unwrap_or_default();
                let aws_http = self.aws_http.clone();
                self.conn(server)?;
                let Some(c) = self.conns.get_mut(&server.addr) else {
                    return Ok(());
                };
                let wire_ok = c.desc.wire.is_some_and(|w| w.1 >= 6);
                let conn = &mut c.conn;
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
                return auth::authenticate(&mut send, mech, &cred, None, None, None, &aws_http)
                    .map_err(|e| match e {
                        Error::Go(t) => Error::Go(format!("error reauthenticating: {t}")),
                        u => u,
                    });
            }
            Mechanism::Default => "DefaultAuthenticator does not support reauthentication",
            Mechanism::ScramSha1 | Mechanism::ScramSha256 => {
                "SCRAM does not support reauthentication"
            }
            Mechanism::MongoDbCr => "MONGODB-CR does not support reauthentication",
            Mechanism::Plain => "Plain authentication does not support reauthentication",
            Mechanism::X509 => "X509 does not support reauthentication",
            Mechanism::Aws => "AWS authentication does not support reauthentication",
        };
        Err(Error::Go(format!("error reauthenticating: {text}")))
    }

    /// `Server.ProcessError`. A "not primary" or "node is recovering" error newer than the
    /// server's topology version (the newer of the server's and the connection's) marks the
    /// server Unknown with the error as its last error and asks its monitor for an
    /// immediate check; "node is shutting down" or a server older than 4.2 also clears its
    /// connection pool. A network error that is not a timeout marks the server Unknown and
    /// clears the pool.
    fn process_error(&mut self, server: &ServerDesc, e: &CommandError) {
        let conn_desc = self.conns.get(&server.addr).map(|c| c.desc.clone());
        if not_primary(e) || node_is_recovering(e) {
            let mut tv = self
                .topo
                .desc
                .servers
                .iter()
                .find(|s| s.addr == server.addr)
                .and_then(|s| s.topology_version);
            if let Some(ctv) = conn_desc.as_ref().and_then(|d| d.topology_version)
                && wire::compare_to_incoming(tv, Some(ctv)) < 0
            {
                tv = Some(ctv);
            }
            if wire::compare_to_incoming(tv, e.topology_version) >= 0 {
                return;
            }
            // Load balanced: the description stays (updateDescription does nothing), there
            // is no monitor to wake; the pool is cleared for the connection's serviceId (one
            // service here) under the same conditions.
            let wire_max = conn_desc.and_then(|d| d.wire).map(|w| w.1);
            self.topo.mark_unknown_tv(
                &server.addr,
                LastError::Go(e.driver_text()),
                e.topology_version,
            );
            self.topo.request_immediate_check();
            if node_is_shutting_down(e) || wire_max.is_none_or(|m| m < 8) {
                self.conns.remove(&server.addr);
            }
            return;
        }
        if e.reply.is_none() && e.labels.iter().any(|l| l == "NetworkError") {
            // The connection is closed after a network error (Go's c.close()).
            self.conns.remove(&server.addr);
            let t = &e.message;
            if t.ends_with("i/o timeout") || t.contains("context deadline exceeded") {
                return;
            }
            self.topo
                .mark_unknown(&server.addr, LastError::Go(e.driver_text()));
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
        let (mut id, coll, mut docs) = first_batch(&reply)?;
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
            let (next_id, batch) = next_batch(&reply)?;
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

/// The documents of a batch (`bsoncore.DocumentSequence` in array style): an element
/// that is not a document stops the cursor.
fn batch_docs(a: &Document) -> Result<Vec<Document>> {
    a.values()
        .map(|v| match v {
            Bson::Document(d) => Ok(d.clone()),
            _ => Err(Error::Go(
                "invalid DocumentSequence: a non-document value was found in sequence".into(),
            )),
        })
        .collect()
}

/// `driver.NewCursorResponse`: the cursor id, the collection of `ns` and the first batch;
/// missing fields are zero (no `firstBatch`: no documents), fields of the wrong type are
/// Go's errors.
fn first_batch(reply: &Document) -> Result<(i64, String, Vec<Document>)> {
    use crate::bson::type_name;
    let cur = match reply.get("cursor") {
        None => return Err(Error::Go("database response does not contain a cursor".into())),
        Some(Bson::Document(c)) => c,
        Some(other) => {
            return Err(Error::Go(format!(
                "cursor should be an embedded document but is BSON type {}",
                type_name(other)
            )));
        }
    };
    let (mut id, mut coll, mut docs) = (0i64, String::new(), Vec::new());
    for (k, v) in &cur.0 {
        match (k.as_slice(), v) {
            (b"firstBatch", Bson::Array(a)) => docs = batch_docs(a)?,
            (b"firstBatch", other) => {
                return Err(Error::Go(format!(
                    "firstBatch should be an array but is a BSON {}",
                    type_name(other)
                )));
            }
            (b"ns", Bson::String(ns)) => {
                let ns = crate::bson::utf8(ns, "a namespace")?;
                let Some((_, c)) = ns.split_once('.') else {
                    return Err(Error::Go(
                        "ns field must contain a valid namespace, but is missing '.'".into(),
                    ));
                };
                coll = c.to_string();
            }
            (b"ns", other) => {
                return Err(Error::Go(format!(
                    "ns should be a string but is a BSON {}",
                    type_name(other)
                )));
            }
            (b"id", Bson::Int64(i)) => id = *i,
            (b"id", other) => {
                return Err(Error::Go(format!(
                    "id should be an int64 but it is a BSON {}",
                    type_name(other)
                )));
            }
            (b"postBatchResumeToken", Bson::Document(_)) => {}
            (b"postBatchResumeToken", other) => {
                return Err(Error::Go(format!(
                    "post batch resume token should be a document but it is a BSON {}",
                    type_name(other)
                )));
            }
            _ => {}
        }
    }
    Ok((id, coll, docs))
}

/// `BatchCursor.getMore`'s reply: `cursor.id` (Int64) and `cursor.nextBatch` (array);
/// a missing value has BSON type `invalid` in Go's text.
fn next_batch(reply: &Document) -> Result<(i64, Vec<Document>)> {
    let lookup = |k: &str| match reply.get("cursor") {
        Some(Bson::Document(c)) => c.get(k),
        _ => None,
    };
    let name = |v: Option<&Bson>| v.map_or("invalid", crate::bson::type_name);
    let id = match lookup("id") {
        Some(Bson::Int64(i)) => *i,
        other => {
            return Err(Error::Go(format!(
                "cursor.id should be an int64 but is a BSON {}",
                name(other)
            )));
        }
    };
    let docs = match lookup("nextBatch") {
        Some(Bson::Array(a)) => batch_docs(a)?,
        other => {
            return Err(Error::Go(format!(
                "cursor.nextBatch should be an array but is a BSON {}",
                name(other)
            )));
        }
    };
    Ok((id, docs))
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
