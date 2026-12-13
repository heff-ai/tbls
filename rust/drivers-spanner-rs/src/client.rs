//! The parts of `cloud.google.com/go/spanner` v1.96.1 tbls uses: `NewClient` (multiplexed
//! session, channel pool, request ids) and `Single().Query(...)` with its resumable stream
//! decoder, over the [`Transport`] seam.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::goerr::{SpannerError, query_escape};
use crate::grpc::{self, Call, CallError, Reply, Status, Transport};
use crate::pb;
use crate::rows::{Decoder, Row};
use crate::{Error, Result};

/// `spanner-go/v` + `internal.Version`.
pub const USER_AGENT: &str = "spanner-go/v1.96.1";
/// `cloud.google.com/go/spanner/internal.Version`.
pub const SPANNER_VERSION: &str = "1.96.1";
/// grpc-go's version in the user agent.
pub const GRPC_VERSION: &str = "1.84.0";

const METHOD_CREATE_SESSION: &str = "/google.spanner.v1.Spanner/CreateSession";
const METHOD_EXECUTE_STREAMING_SQL: &str = "/google.spanner.v1.Spanner/ExecuteStreamingSql";

/// `maxBytesBetweenResumeTokens`.
const MAX_BYTES_BETWEEN_RESUME_TOKENS: usize = 128 * 1024 * 1024;

/// `randIDForProcess`: 16 hex digits of a crypto-random uint64 in `[0, MaxUint64)`.
pub fn rand_id_for_process() -> Result<String> {
    static ID: OnceLock<std::result::Result<String, String>> = OnceLock::new();
    ID.get_or_init(|| {
        loop {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
            let v = u64::from_le_bytes(b);
            if v != u64::MAX {
                return Ok(format!("{v:016x}"));
            }
        }
    })
    .clone()
    // Go 1.24+'s crypto/rand.Read cannot fail: the runtime dies (`fatal error: crypto/rand:
    // failed to read random data`, exit 2). The port reports the same text with exit 1 (the
    // OS refused randomness; godiag has no fatal-error form).
    .map_err(|e| {
        Error::Go(format!(
            "crypto/rand: failed to read random data (see https://go.dev/issue/66821): {e}"
        ))
    })
}

/// `cidGen.nextClientIDAndOrdinal(database)`: process-wide per-database client ordinals.
pub fn next_client_ordinal(database: &str) -> u64 {
    static IDS: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    let m = IDS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let id = g.get(database).map_or(1, |v| v + 1);
    g.insert(database.to_string(), id);
    id
}

/// A uniformly random duration in `[1ns, max]` (gax `Backoff.Pause`'s `1 + rand.Int63n(cur)`).
fn jitter(max: Duration) -> Duration {
    let n = u64::try_from(max.as_nanos()).unwrap_or(u64::MAX).max(1);
    let mut b = [0u8; 8];
    // A failed OS RNG only makes the pause deterministic (the full span).
    let r = match getrandom::getrandom(&mut b) {
        Ok(()) => u64::from_le_bytes(b) % n,
        Err(_) => n - 1,
    };
    Duration::from_nanos(1 + r)
}

/// gax `Backoff{Initial, Max: 32s, Multiplier: 1.3}`.
struct Backoff {
    cur: Duration,
}

impl Backoff {
    /// The gapic CreateSession backoff (initial 250ms).
    fn new() -> Self {
        Self::with_initial(Duration::from_millis(250))
    }
    /// `DefaultRetryBackoff` of the stream decoder uses 20ms.
    fn with_initial(cur: Duration) -> Self {
        Backoff { cur }
    }
    fn pause(&mut self) -> Duration {
        let d = jitter(self.cur);
        self.cur = self.cur.mul_f64(1.3).min(Duration::from_secs(32));
        d
    }
}

/// Time as the client sees it (deadlines and backoff pauses); tests use a virtual clock.
pub trait Clock {
    fn now(&self) -> Instant;
    fn sleep(&self, d: Duration);
}

/// The real clock.
pub struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The credentials attached to each RPC.
pub trait PerRpcAuth {
    /// The `authorization` / `x-goog-user-project` metadata, or the error text grpc-go wraps
    /// as `transport: per-RPC creds failed due to error: <e>`.
    fn metadata(&self) -> std::result::Result<Vec<(String, String)>, Error>;
}

impl PerRpcAuth for gcpauth::ClientAuth {
    fn metadata(&self) -> std::result::Result<Vec<(String, String)>, Error> {
        self.request_headers()
    }
}

/// Client settings from the environment.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// `SPANNER_OPTIMIZER_VERSION`.
    pub optimizer_version: String,
    /// `SPANNER_OPTIMIZER_STATISTICS_PACKAGE`.
    pub optimizer_statistics_package: String,
    /// `SPANNER_ENABLE_END_TO_END_TRACING=true`.
    pub end_to_end_tracing: bool,
    /// `SPANNER_DISABLE_AFE_SERVER_TIMING=false` (adds the AFE server-timing header).
    pub afe_server_timing: bool,
}

/// What the multiplexed session creation ended with.
enum SessionState {
    Pending,
    Ready(String),
    Failed(Error),
}

/// A `*spanner.Client` with one multiplexed session.
pub struct Client<'a> {
    database: String,
    nth_client: u64,
    nth_request: u32,
    rand_id: String,
    config: Config,
    transport: &'a mut dyn Transport,
    auth: Option<&'a dyn PerRpcAuth>,
    session: SessionState,
    /// `sessionManager.clientPool` (channel ids) and its round-robin counter.
    client_pool: Vec<u64>,
    rr: usize,
    /// Deadline of `CreateSession` (gax `WithTimeout(30s)`).
    create_session_timeout: Duration,
    clock: Box<dyn Clock>,
    /// `GOOGLE_SDK_GO_LOGGING_LEVEL` (the generated client's `internallog.New(nil)`).
    pub log: goslog::internallog::Logger,
}

/// The outcome of one RPC attempt, as grpc-go reports it to the caller.
enum Attempt {
    Reply(Reply),
    /// A status error the RPC failed with before any response (connection, credentials,
    /// deadline).
    Status(Status),
}

impl<'a> Client<'a> {
    /// `NewClient(ctx, database)` after `validDatabaseName`.
    pub fn new(
        database: &str,
        config: Config,
        transport: &'a mut dyn Transport,
        auth: Option<&'a dyn PerRpcAuth>,
        rand_id: String,
    ) -> Self {
        // The pool's `Conn()` round-robins from index 1: the session's channel gets id 1,
        // then `getRoundRobinClientLocked` builds the client pool from the next four
        // `Conn()`s: ids 2, 3, 4 and 1 again.
        Client {
            nth_client: next_client_ordinal(database),
            database: database.to_string(),
            nth_request: 0,
            rand_id,
            config,
            transport,
            auth,
            session: SessionState::Pending,
            client_pool: vec![2, 3, 4, 1],
            rr: 0,
            create_session_timeout: Duration::from_secs(30),
            clock: Box::new(RealClock),
            log: goslog::internallog::Logger::off(),
        }
    }

    /// Replaces the clock (tests).
    pub fn set_clock(&mut self, clock: Box<dyn Clock>) {
        self.clock = clock;
    }

    /// Overrides the CreateSession timeout (tests).
    pub fn set_create_session_timeout(&mut self, d: Duration) {
        self.create_session_timeout = d;
    }

    fn request_id(&self, channel: u64, nth: u32, attempt: u32) -> String {
        format!(
            "1.{}.{}.{}.{}.{}",
            self.rand_id, self.nth_client, channel, nth, attempt
        )
    }

    /// `sc.md` (+ route-to-leader) + gapic headers + request id. ADR-019: the generated
    /// client's `x-goog-api-client: gl-go/<go> gccl/<v> gapic/<v> gax/<v> grpc/<v> pb/<v>`
    /// (client usage metrics; Spanner and the emulator answer without it) is not sent; the
    /// static `user-agent: spanner-go/v1.96.1 grpc-go/1.84.0` is kept.
    fn metadata(
        &self,
        params: String,
        request_id: String,
        route_to_leader: bool,
    ) -> Vec<(String, String)> {
        let mut md = vec![
            ("x-goog-request-params".to_string(), params),
            (
                "google-cloud-resource-prefix".to_string(),
                self.database.clone(),
            ),
        ];
        if self.config.end_to_end_tracing {
            md.push(("x-goog-spanner-end-to-end-tracing".into(), "true".into()));
        }
        if self.config.afe_server_timing {
            md.push((
                "x-goog-spanner-enable-afe-server-timing".into(),
                "true".into(),
            ));
        }
        if route_to_leader {
            md.push(("x-goog-spanner-route-to-leader".into(), "true".into()));
        }
        md.push(("x-goog-spanner-request-id".into(), request_id));
        md
    }

    /// One RPC attempt: connect, per-RPC credentials, send.
    fn attempt(&mut self, channel: u64, mut call: Call) -> Result<Attempt> {
        // GOOGLE_SDK_GO_LOGGING_LEVEL: executeRPC's `api request` / the streaming pair.
        let streaming = call.method == METHOD_EXECUTE_STREAMING_SQL;
        if streaming {
            crate::logging::streaming(&self.log, false);
        } else {
            crate::logging::create_session_request(&self.log, &call.metadata, &self.database);
        }
        let stream_created = |log: &goslog::internallog::Logger| {
            if streaming {
                crate::logging::streaming(log, true);
            }
        };
        // grpc-go picks a ready transport first (connecting), then asks for credentials.
        if let Err(e) = self.transport.connect(channel, call.deadline) {
            stream_created(&self.log);
            return self.call_error(e);
        }
        if let Some(a) = self.auth {
            match a.metadata() {
                Ok(h) => call.metadata.extend(h),
                Err(Error::Go(e)) => {
                    stream_created(&self.log);
                    return Ok(Attempt::Status(Status {
                        code: grpc::UNAUTHENTICATED,
                        message: format!("transport: per-RPC creds failed due to error: {e}")
                            .into_bytes(),
                        details: Vec::new(),
                    }));
                }
                Err(e) => return Err(e),
            }
        }
        stream_created(&self.log);
        match self.transport.call(channel, &call) {
            Ok(r) => Ok(Attempt::Reply(r)),
            Err(e) => self.call_error(e),
        }
    }

    fn call_error(&self, e: CallError) -> Result<Attempt> {
        match e {
            // grpc-go's `ConnectionError`: `connection error: desc = "<desc>"` (Unavailable;
            // gax does not retry a certificate signed by an unknown authority).
            CallError::Connect(t) => Ok(Attempt::Status(Status {
                code: grpc::UNAVAILABLE,
                message: format!(
                    "connection error: desc = {}",
                    crate::goerr::quote(grpc::connection_desc(&t).as_bytes())?
                )
                .into_bytes(),
                details: Vec::new(),
            })),
            CallError::Handshake(t) => Ok(Attempt::Status(Status {
                code: grpc::UNAVAILABLE,
                message: format!(
                    "connection error: desc = {}",
                    crate::goerr::quote(
                        format!("transport: authentication handshake failed: {t}").as_bytes()
                    )?
                )
                .into_bytes(),
                details: Vec::new(),
            })),
            CallError::Unavailable(t) => Ok(Attempt::Status(Status {
                code: grpc::UNAVAILABLE,
                message: t.into_bytes(),
                details: Vec::new(),
            })),
            CallError::Deadline => Ok(Attempt::Status(Status {
                code: grpc::DEADLINE_EXCEEDED,
                message: b"context deadline exceeded".to_vec(),
                details: Vec::new(),
            })),
            CallError::Other(e) => Err(e),
        }
    }

    /// `executeCreateMultiplexedSession`: `CreateSession` with gax's retry on
    /// Unavailable/ResourceExhausted within 30 seconds.
    fn create_session(&mut self) -> Result<std::result::Result<String, SpannerError>> {
        let deadline = self.clock.now() + self.create_session_timeout;
        self.nth_request += 1;
        let nth = self.nth_request;
        let channel = 1;
        let mut attempt = 1u32;
        let mut backoff = Backoff::new();
        loop {
            let call = Call {
                method: METHOD_CREATE_SESSION,
                metadata: self.metadata(
                    format!("database={}", query_escape(&self.database)),
                    self.request_id(channel, nth, attempt),
                    true,
                ),
                message: pb::create_session_request(&self.database, ""),
                deadline: Some(deadline),
            };
            let status = match self.attempt(channel, call)? {
                Attempt::Reply(r) if r.status.code == grpc::OK => {
                    let Some(m) = r.messages.first() else {
                        // A unary RPC that ends OK without a message: grpc-go returns
                        // io.ErrUnexpectedEOF, which toSpannerError makes Unknown.
                        let mut e = SpannerError::new(grpc::UNKNOWN, "unexpected EOF");
                        e.request_id = self.request_id(channel, nth, attempt);
                        self.actionable_log(&e, "*spanner.Error", attempt - 1);
                        return Ok(Err(e));
                    };
                    let name = pb::session_name(m)?;
                    crate::logging::create_session_response(&self.log, m)?;
                    return Ok(Ok(name));
                }
                Attempt::Reply(r) => r.status,
                Attempt::Status(s) => s,
            };
            let retry = matches!(status.code, grpc::UNAVAILABLE | grpc::RESOURCE_EXHAUSTED)
                && !String::from_utf8_lossy(&status.message)
                    .contains("x509: certificate signed by unknown authority");
            if !retry {
                let e = self.status_error(&status, channel, nth, attempt)?;
                let ty = if matches!(status.code, grpc::UNKNOWN | grpc::INTERNAL) {
                    "*spanner.Error".to_string()
                } else {
                    crate::logging::status_type(status.code)
                };
                self.actionable_log_with(&e, &ty, attempt - 1, &status);
                return Ok(Err(e));
            }
            let pause = backoff.pause();
            let now = self.clock.now();
            if now + pause >= deadline {
                self.clock.sleep(deadline.saturating_duration_since(now));
                // gax.Sleep returns ctx.Err(): `toSpannerError` of context.DeadlineExceeded.
                let e = SpannerError::new(grpc::DEADLINE_EXCEEDED, "context deadline exceeded");
                crate::logging::gax_actionable(
                    &self.log,
                    "CLIENT_TIMEOUT",
                    "DEADLINE_EXCEEDED",
                    "context deadline exceeded",
                    attempt - 1,
                    None,
                );
                return Ok(Err(e));
            }
            self.clock.sleep(pause);
            attempt += 1;
        }
    }

    /// gax's `gcp.client.request` warning for a terminal CreateSession failure.
    fn actionable_log(&self, e: &SpannerError, error_type: &str, resends: u32) {
        let text = e.text().unwrap_or_default();
        crate::logging::gax_actionable(
            &self.log,
            error_type,
            &crate::logging::status_type(e.code),
            &text,
            resends,
            None,
        );
    }

    /// [`Self::actionable_log`] with the status's `google.rpc.ErrorInfo` (reason, domain,
    /// metadata), as apierror parses it.
    fn actionable_log_with(&self, e: &SpannerError, error_type: &str, resends: u32, s: &Status) {
        let text = e.text().unwrap_or_default();
        let info = crate::logging::error_info(&s.details);
        let ty = info
            .as_ref()
            .map(|i| i.reason.clone())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| error_type.to_string());
        crate::logging::gax_actionable(
            &self.log,
            &ty,
            &crate::logging::status_type(e.code),
            &text,
            resends,
            info.as_ref(),
        );
    }

    /// A status error through `requestIDHeaderInjector` (`augmentErrorWithRequestID`).
    fn status_error(
        &self,
        s: &Status,
        channel: u64,
        nth: u32,
        attempt: u32,
    ) -> Result<SpannerError> {
        // Never called with OK (X): every caller checks the code first.
        let mut e = if s.code == grpc::UNKNOWN {
            // `&Error{codes.Unknown, .., err.Error(), ..}`: desc is the whole status text.
            let mut d = b"rpc error: code = Unknown desc = ".to_vec();
            d.extend_from_slice(&s.message);
            SpannerError::new(grpc::UNKNOWN, d)
        } else if s.code == grpc::DEADLINE_EXCEEDED {
            // augmentErrorWithRequestID treats a DeadlineExceeded status as a potential
            // commit: toSpannerErrorWithCommitInfo(err, true) appends the outcome note.
            let mut d = s.message.clone();
            d.extend_from_slice(b", transaction outcome unknown");
            SpannerError::new(s.code, d)
        } else {
            SpannerError::new(s.code, s.message.clone())
        };
        e.request_id = self.request_id(channel, nth, attempt);
        Ok(e)
    }

    /// `sessionManager.takeMultiplexed`.
    fn session(&mut self) -> Result<String> {
        if matches!(self.session, SessionState::Pending) {
            self.session = match self.create_session()? {
                Ok(name) => SessionState::Ready(name),
                Err(e) => SessionState::Failed(e.into()),
            };
        }
        match &self.session {
            SessionState::Ready(n) => Ok(n.clone()),
            SessionState::Failed(e) => Err(e.clone()),
            // Set just above (X): no session name.
            SessionState::Pending => Ok(String::new()),
        }
    }

    /// `client.Single().Query(ctx, stmt)` iterated to the end, calling `f` for each row as
    /// `RowIterator.Next` yields it. `f`'s error stops the iteration (Go returns it).
    ///
    /// The `resumableStreamDecoder` is reproduced: results are queued until a new resume
    /// token arrives (or the stream ends, or 128 MiB pass without a token), and a stream that
    /// fails with a retryable status is restarted from the last resume token after a backoff
    /// (forever, as in Go, whose query context has no deadline).
    pub fn query(&mut self, sql: &str, mut f: impl FnMut(&Row) -> Result<()>) -> Result<()> {
        let session = self.session()?;
        let channel = self
            .client_pool
            .get(self.rr % self.client_pool.len().max(1))
            .copied()
            .unwrap_or(1);
        self.rr += 1;
        // The query's request id ordinal (`reqIDInjectorOrNew` in the first `next()`).
        self.nth_request += 1;
        let nth = self.nth_request;

        let mut decoder = Decoder::default();
        let mut resume_token: Vec<u8> = Vec::new();
        let mut attempt = 0u32;
        let mut backoff = Backoff::with_initial(Duration::from_millis(20));
        let mut yield_set = |prs: &pb::PartialResultSet, decoder: &mut Decoder| -> Result<()> {
            let rows = decoder.add(prs).map_err(Error::from)?;
            for r in &rows {
                f(r)?;
            }
            Ok(())
        };
        loop {
            // unConnected: start (or restart) the stream.
            attempt += 1;
            let req = pb::execute_sql_request(&pb::ExecuteSql {
                session: &session,
                sql,
                seqno: 1,
                optimizer_version: &self.config.optimizer_version,
                optimizer_statistics_package: &self.config.optimizer_statistics_package,
                resume_token: &resume_token,
            });
            let call = Call {
                method: METHOD_EXECUTE_STREAMING_SQL,
                metadata: self.metadata(
                    format!("session={}", query_escape(&session)),
                    self.request_id(channel, nth, attempt),
                    false,
                ),
                message: req,
                deadline: None,
            };
            let reply = match self.attempt(channel, call)? {
                Attempt::Reply(r) => r,
                Attempt::Status(s) => match stream_retry_delay(&s, &mut backoff)? {
                    Some(d) => {
                        self.clock.sleep(d);
                        continue;
                    }
                    None => return Err(self.status_error(&s, channel, nth, attempt)?.into()),
                },
            };

            // queueingRetryable / queueingUnretryable.
            let mut queue: Vec<pb::PartialResultSet> = Vec::new();
            let mut bytes_between = 0usize;
            let mut unretryable = false;
            let mut finished = false;
            for m in &reply.messages {
                let prs = pb::decode_partial_result_set(m)?;
                let last = prs.last;
                let token = prs.resume_token.clone();
                let new_token = !token.is_empty() && token != resume_token;
                if !unretryable && !new_token {
                    bytes_between += prs.size;
                }
                queue.push(prs);
                if last {
                    finished = true;
                    break;
                }
                if new_token {
                    // Everything queued up to the token-bearing result is yielded.
                    for q in queue.drain(..) {
                        yield_set(&q, &mut decoder)?;
                    }
                    backoff = Backoff::with_initial(Duration::from_millis(20));
                    resume_token = token;
                    bytes_between = 0;
                    unretryable = false;
                    continue;
                }
                if !unretryable && bytes_between >= MAX_BYTES_BETWEEN_RESUME_TOKENS {
                    unretryable = true;
                }
                if unretryable {
                    for q in queue.drain(..) {
                        yield_set(&q, &mut decoder)?;
                    }
                    backoff = Backoff::with_initial(Duration::from_millis(20));
                }
            }
            if finished || reply.status.code == grpc::OK {
                // finished (last flag or EOF): the queue is drained, one `next()` per result
                // plus a final one. In the finished state `next()` drops the request-id
                // injector, so every `next()` after the one that reached it takes a new
                // ordinal: one per result still queued.
                self.nth_request += u32::try_from(queue.len()).unwrap_or(u32::MAX);
                for q in queue.drain(..) {
                    yield_set(&q, &mut decoder)?;
                }
                if !decoder.done() {
                    return Err(SpannerError::new(9, "read completed with active stream").into());
                }
                return Ok(());
            }
            // The stream failed: queued results without a resume token are dropped; Go
            // restarts from the last token when the status is retryable.
            if !unretryable && let Some(d) = stream_retry_delay(&reply.status, &mut backoff)? {
                self.clock.sleep(d);
                continue;
            }
            return Err(self
                .status_error(&reply.status, channel, nth, attempt)?
                .into());
        }
    }
}

/// `spannerRetryer.Retry` with the stream decoder's codes (Unavailable, Internal,
/// ResourceExhausted): the pause before the retry when Go retries.
fn stream_retry_delay(s: &Status, backoff: &mut Backoff) -> Result<Option<Duration>> {
    let msg = String::from_utf8_lossy(&s.message);
    let retry_code = match s.code {
        grpc::UNAVAILABLE | grpc::RESOURCE_EXHAUSTED => true,
        grpc::INTERNAL => [
            "stream terminated by RST_STREAM",
            "HTTP/2 error code: INTERNAL_ERROR",
            "Connection closed with unknown cause",
            "Received unexpected EOS on DATA frame from server",
            "Authentication backend internal server error. Please retry",
        ]
        .iter()
        .any(|p| msg.contains(p)),
        _ => false,
    };
    if !retry_code {
        return Ok(None);
    }
    let pause = backoff.pause();
    let server = pb::retry_delay_nanos(&s.details)?;
    if s.code == grpc::RESOURCE_EXHAUSTED && !matches!(server, Some(d) if d > 0) {
        return Ok(None);
    }
    Ok(Some(match server {
        Some(d) => Duration::from_nanos(u64::try_from(d.max(0)).unwrap_or(u64::MAX)),
        None => pause,
    }))
}
