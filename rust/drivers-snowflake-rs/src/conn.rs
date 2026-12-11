//! gosnowflake `snowflakeConn` (`driver.go`, `connection.go`, `connection_util.go`,
//! `heartbeat.go`, `htap.go`) and `snowflakeRows` with its chunk downloader, for the
//! statements tbls runs.
//!
//! ADR-019 (no incidental telemetry): gosnowflake's client telemetry (`telemetry.go`:
//! `/telemetry/send` with the connection identifier shape, the connection parameters,
//! `client_sql_exception` and the minicore lines) and its cloud platform detection
//! (`platform_detection.go`: EC2/Azure/GCE metadata probes and a signed STS call, made only
//! to fill the login request's `PLATFORM` list) are not reproduced. The login says
//! `"PLATFORM":["disabled"]`, as Go does with `SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true`.
//! The heartbeat (session keep-alive) and session renewal are kept.

use std::collections::BTreeMap;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use datasource_rs::neturl::Values;
use serde_json::Value;

use crate::auth::{self, LoginInput};
use crate::config::{self, Bool, CertRevocationCheckMode, Config};
use crate::errors::{Error, Result, SnowflakeError, go};
use crate::gojson::{self, JsonWriter, field, field_str};
use crate::responses::{
    CHUNK, EXEC_RESPONSE, EXEC_RESPONSE_DATA, QUERY_CONTEXT, QUERY_CONTEXT_ENTRY,
    QUERY_CONTEXT_TYPE, ROW_TYPE,
};
use crate::rest::{HEARTBEAT_PATH, Rest, RetryCfg, get_headers, set_header};
use crate::rng::{Rand, new_uuid};

/// A bound argument (tbls only binds strings).
#[derive(Debug, Clone)]
pub enum Arg {
    Text(String),
}

#[derive(Debug, Clone, Default)]
struct QcEntry {
    id: i64,
    timestamp: i64,
    priority: i64,
    context: String,
}

/// A column of a result (`query.ExecResponseRowType`, the parts used).
#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub r#type: String,
    /// `len(fields)` (structured types).
    pub fields: usize,
    /// `scale` (Arrow results).
    pub scale: i64,
}

/// A query result, materialized (gosnowflake keeps the first chunk in memory and downloads
/// the others; every row is read by tbls).
#[derive(Debug, Clone)]
pub struct Rows {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Option<String>>>,
    /// `rows.Err()`: why `Next` stopped early (a value conversion, or a result chunk that
    /// failed for good). tbls' loops ignore it (Go's `for rows.Next()` simply ends);
    /// `QueryRow(...).Scan` returns it when no row came first.
    pub err: Option<Error>,
    /// The log lines Go writes while `rows.Next` returns row `pos` (`pos == rows.len()`:
    /// the `Next` that ends the iteration), in order; the port reads the rows ahead.
    pub events: Vec<(usize, crate::log::LogEvent)>,
    /// `Rows.Close`'s line.
    pub close_event: Option<crate::log::LogEvent>,
    pub logger: crate::log::Logger,
    emitted: std::cell::Cell<usize>,
    closed: std::cell::Cell<bool>,
    /// `Rows.Columns`'s line (database/sql asks for the columns again for a Scan error).
    pub columns_event: Option<crate::log::LogEvent>,
}

impl Rows {
    fn emit_while(&self, keep: impl Fn(usize) -> bool) {
        let mut i = self.emitted.get();
        while let Some((pos, e)) = self.events.get(i) {
            if !keep(*pos) {
                break;
            }
            self.logger.emit(e);
            i += 1;
        }
        self.emitted.set(i);
    }

    /// `rows.Next()` returning row `i` (call before scanning it).
    pub fn next_row(&self, i: usize) {
        self.emit_while(|p| p <= i);
    }

    /// The `rows.Next()` that returns false, then `Rows.Close`.
    pub fn finish(&self) {
        self.emit_while(|_| true);
        self.close();
    }

    /// `Rows.Close` (database/sql calls the driver once).
    pub fn close(&self) {
        if self.closed.replace(true) {
            return;
        }
        if let Some(e) = &self.close_event {
            self.logger.emit(e);
        }
    }

    /// `rows.Columns()` called again (a Scan error names the column).
    pub fn columns_again(&self) {
        if let Some(e) = &self.columns_event {
            self.logger.emit(e);
        }
    }

    /// `QueryRow(...).Scan`: one `Next`, then `Rows.Close`.
    pub fn finish_after_first(&self) {
        if self.rows.is_empty() {
            self.finish();
            return;
        }
        self.next_row(0);
        self.close();
    }
}

/// One logged-in session (`snowflakeConn`).
pub struct Conn {
    pub cfg: Config,
    pub rest: Arc<Rest>,
    sequence: u64,
    sync_params: Arc<Mutex<BTreeMap<String, String>>>,
    qcc: Vec<QcEntry>,
    /// `sc.ctx`'s session id (after login).
    session_id: i64,
    heartbeat: Option<Heartbeat>,
}

struct Heartbeat {
    stop: mpsc::Sender<()>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// `createTransport`'s revocation check: OCSP and CRL together fail.
pub(crate) fn check_transport(cfg: &Config) -> Result<()> {
    let ocsp = config::ocsp_enabled(cfg);
    let crl = cfg.cert_revocation_check_mode != CertRevocationCheckMode::Disabled;
    if ocsp && crl {
        return Err(go(
            "both OCSP and CRL cannot be enabled at the same time, please disable one of them",
        ));
    }
    Ok(())
}

impl Conn {
    /// `SnowflakeDriver.OpenWithConfig` for a configuration `ParseDSN` +
    /// `FillMissingConfigParameters` produced.
    pub fn open(mut cfg: Config, opts: &crate::Options) -> Result<Conn> {
        let started = Instant::now();
        let lg = &opts.logger;
        config::validate(&cfg)?;
        // `logger.SetLogLevel(config.Tracing)` (user-configurable logging, ADR-019).
        if !cfg.tracing.is_empty() {
            lg.set_log_level(&cfg.tracing).map_err(go)?;
        }
        lg.info("driver.go:73", "OpenWithConfig", None);
        if cfg.connection_diagnostics_enabled {
            crate::diagnosis::run(&cfg, lg);
        }
        // buildSnowflakeConn: initPlatformDetection (ADR-019: off), initEasyLogging, the
        // transport.
        crate::easylog::init(lg, &cfg.client_config_file)?;
        lg.debug(
            "connection.go:636",
            &format!(
                "Building snowflakeConn: host: {}, account: {}, user: {}, password existed: {}, role: {}, database: {}, schema: {}, warehouse: {}, {}",
                cfg.host,
                cfg.account,
                cfg.user,
                !cfg.password.is_empty(),
                cfg.role,
                cfg.database,
                cfg.schema,
                cfg.warehouse,
                config::describe_proxy(&cfg)
            ),
            None,
        );
        crate::transport::log_create_transport(
            lg,
            &cfg,
            crate::transport::TransportKind::Snowflake,
        )?;
        check_transport(&cfg)?;
        let transport: Arc<dyn crate::transport::Transport> = match &opts.transport {
            Some(t) => Arc::clone(t),
            None => Arc::new(crate::transport::GoHttp::with_revocation(
                crate::transport::TransportKind::Snowflake,
                crate::transport::DsnProxy::from_config(&cfg).as_ref(),
                crate::crl::revocation_hook(&cfg, lg)?,
            )?),
        };
        if crate::gofmt::to_lower(&cfg.host).ends_with(".snowflakecomputing.cn") {
            lg.info("driver.go:90", "Connecting to CHINA Snowflake domain", None);
        } else {
            lg.info(
                "driver.go:92",
                "Connecting to GLOBAL Snowflake domain",
                None,
            );
        }
        auth::apply_auth_defaults(&mut cfg);
        let env = crate::env::client_env()?;
        let rest = Arc::new(Rest {
            protocol: cfg.protocol.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            login_timeout: cfg.login_timeout,
            request_timeout: cfg.request_timeout,
            max_retry_count: cfg.max_retry_count,
            client_timeout: cfg.client_timeout,
            jwt_client_timeout: cfg.jwt_client_timeout,
            transport,
            tokens: Mutex::new(Default::default()),
            rand: Rand::default(),
            logger: opts.logger.clone(),
        });
        let sync_params = cfg.params.clone();
        let mut input = LoginInput {
            cfg: &cfg,
            env: &env,
            application_path: auth::application_path(),
            sync_params: &sync_params,
            mfa_token: String::new(),
            custom_transport: opts.transport.clone(),
            browser: Default::default(),
        };
        let data = match auth::authenticate_with_config(&rest, &mut input) {
            Ok(d) => d,
            Err(Error::Go(m)) => {
                // sc.cleanup()
                rest.logger
                    .debug("connection.go:290", "Snowflake connection closing.", None);
                rest.logger.error(
                    "driver.go:96",
                    &format!(
                        "Failed to authenticate. Connection failed after {} milliseconds",
                        crate::godur::duration_string(started.elapsed().as_nanos() as i64)
                    ),
                    None,
                );
                return Err(Error::Go(m));
            }
            Err(e) => return Err(e),
        };
        let mut conn = Conn {
            cfg,
            rest,
            sequence: 0,
            sync_params: Arc::new(Mutex::new(sync_params)),
            qcc: Vec::new(),
            session_id: data.session_id,
            heartbeat: None,
        };
        conn.populate_session_parameters(&data.parameters, &data.parameters_sharp, None);
        // ADR-019: no configureTelemetry / connection telemetry (see the module docs).
        conn.start_heartbeat();
        conn.rest.logger.info(
            "driver.go:111",
            &format!(
                "Connected successfully after {} milliseconds",
                crate::godur::duration_string(started.elapsed().as_nanos() as i64)
            ),
            None,
        );
        Ok(conn)
    }

    fn param(&self, k: &str) -> Option<String> {
        match self.sync_params.lock() {
            Ok(p) => p.get(k).cloned(),
            Err(p) => p.into_inner().get(k).cloned(),
        }
    }

    /// `populateSessionParameters` (`sid`: the connection context's session id, none
    /// right after the login).
    fn populate_session_parameters(
        &mut self,
        params: &[(String, String)],
        sharp: &str,
        sid: Option<i64>,
    ) {
        let lg = self.rest.logger.clone();
        lg.trace("connection_util.go:242", &format!("params: {sharp}"), sid);
        let mut p = match self.sync_params.lock() {
            Ok(p) => p,
            Err(e) => e.into_inner(),
        };
        for (k, v) in params {
            lg.trace(
                "connection_util.go:263",
                &format!("parameter. name: {k}, value: {v}"),
                sid,
            );
            p.insert(crate::gofmt::to_lower(k), v.clone());
        }
    }

    fn start_heartbeat(&mut self) {
        if self.param("client_session_keep_alive").as_deref() != Some("true") {
            return;
        }
        let lg = self.rest.logger.clone();
        let sid = Some(self.session_id);
        // getClientSessionKeepAliveHeartbeatFrequency, then newHeartBeat.
        let mut interval_ns: i64 = 3600 * 1_000_000_000;
        if let Some(v) = self.param("client_session_keep_alive_heartbeat_frequency") {
            match crate::gostrconv::atoi(&v) {
                Ok(n) => interval_ns = n.wrapping_mul(1_000_000_000),
                Err(Error::Go(e)) => lg.warn(
                    "connection_util.go:37",
                    &format!(
                        "Failed to parse client session keepalive heartbeat frequency: {e}. Falling back to default."
                    ),
                    None,
                ),
                Err(e) => return_err_ignored(e),
            }
        }
        lg.debug(
            "heartbeat.go:24",
            &format!(
                "Using heartbeat with custom interval: {}",
                crate::gofmt::dur(interval_ns)
            ),
            None,
        );
        const MIN: i64 = 900 * 1_000_000_000;
        const MAX: i64 = 3600 * 1_000_000_000;
        if interval_ns < MIN {
            lg.warn(
                "heartbeat.go:26",
                &format!(
                    "Heartbeat interval {} is less than minimum 15m0s, using minimum",
                    crate::gofmt::dur(interval_ns)
                ),
                None,
            );
            interval_ns = MIN;
        } else if interval_ns > MAX {
            lg.warn(
                "heartbeat.go:29",
                &format!(
                    "Heartbeat interval {} is greater than maximum 1h0m0s, using maximum",
                    crate::gofmt::dur(interval_ns)
                ),
                None,
            );
            interval_ns = MAX;
        }
        let interval = Duration::from_nanos(interval_ns as u64);
        lg.debug("connection_util.go:54", "Start heart beat", sid);
        let (tx, rx) = mpsc::channel::<()>();
        let rest = Arc::clone(&self.rest);
        let handle = std::thread::spawn(move || {
            let hsid = Some(rest.tokens().session_id);
            loop {
                match rx.recv_timeout(interval) {
                    Err(RecvTimeoutError::Timeout) => {
                        if let Err(Error::Go(m)) = heartbeat_main(&rest) {
                            rest.logger.error(
                                "heartbeat.go:56",
                                &format!("failed to heartbeat: {m}"),
                                hsid,
                            );
                        }
                    }
                    _ => {
                        rest.logger
                            .info("heartbeat.go:59", "stopping heartbeat", hsid);
                        return;
                    }
                }
            }
        });
        lg.info(
            "heartbeat.go:70",
            "heartbeat started",
            Some(self.rest.tokens().session_id),
        );
        self.heartbeat = Some(Heartbeat {
            stop: tx,
            handle: Some(handle),
        });
    }

    fn stop_heartbeat(&mut self) {
        if let Some(mut h) = self.heartbeat.take() {
            let sid = Some(self.session_id);
            self.rest
                .logger
                .debug("connection_util.go:64", "Stop heart beat", sid);
            let _ = h.stop.send(());
            if let Some(j) = h.handle.take() {
                let _ = j.join();
            }
            let tsid = Some(self.rest.tokens().session_id);
            self.rest
                .logger
                .info("heartbeat.go:78", "heartbeat stopped", tsid);
        }
    }

    /// `snowflakeConn.Close`.
    pub fn close(mut self) {
        let sid = Some(self.session_id);
        let lg = self.rest.logger.clone();
        lg.info("connection.go:297", "Closing connection", sid);
        // ADR-019: no telemetry batch to send.
        self.stop_heartbeat();
        if !self.cfg.server_session_keep_alive {
            lg.debug(
                "connection.go:306",
                "Closing session since ServerSessionKeepAlive is false",
                sid,
            );
            if let Err(Error::Go(m)) = self.rest.close_session(self.rest.request_timeout, sid) {
                lg.error(
                    "connection.go:319",
                    &format!("error while closing session: {m}"),
                    sid,
                );
            }
        } else {
            lg.info(
                "connection.go:322",
                "Skipping session close since ServerSessionKeepAlive is true",
                sid,
            );
        }
        lg.debug("connection.go:290", "Snowflake connection closing.", sid);
    }

    /// The JSON of `buildQueryContext`.
    fn query_context_json(&self, w: &mut JsonWriter) {
        w.key("queryContextDTO");
        w.begin_object_value();
        if !self.qcc.is_empty() {
            w.key("entries");
            w.begin_array_value();
            for e in &self.qcc {
                w.begin_object_value();
                // gosnowflake never copies the context data (it sets it only when empty).
                w.key("context");
                w.begin_object_value();
                w.end_object();
                w.key("id");
                w.raw(&e.id.to_string());
                w.key("priority");
                w.raw(&e.priority.to_string());
                if e.timestamp != 0 {
                    w.key("timestamp");
                    w.raw(&e.timestamp.to_string());
                }
                w.end_object();
            }
            w.end_array();
        }
        w.end_object();
    }

    /// `queryContextCache.add`.
    fn qcc_add(&mut self, entries: Vec<QcEntry>) -> Result<()> {
        if entries.is_empty() {
            self.qcc.clear();
            return Ok(());
        }
        for n in entries {
            self.rest.logger.debug(
                "htap.go:37",
                &format!(
                    "adding query context: {{{} {} {} {}}}",
                    n.id, n.timestamp, n.priority, n.context
                ),
                None,
            );
            let mut processed = false;
            for e in self.qcc.iter_mut() {
                if n.id == e.id {
                    processed = true;
                    if n.timestamp > e.timestamp
                        || (n.timestamp == e.timestamp && n.priority != e.priority)
                    {
                        *e = n.clone();
                    }
                }
            }
            if !processed {
                for e in self.qcc.iter_mut() {
                    if n.priority == e.priority {
                        *e = n.clone();
                        processed = true;
                    }
                }
            }
            if !processed {
                self.qcc.push(n);
            }
        }
        self.qcc.sort_by_key(|e| e.priority);
        // getQueryContextCacheSize: syncParams keys are lower case, so the upper-case
        // lookup never finds the parameter.
        let size = match self.param("QUERY_CONTEXT_CACHE_SIZE") {
            Some(s) => match crate::gostrconv::atoi(&s) {
                Ok(n) => n,
                Err(e) => {
                    self.rest.logger.warn(
                        "htap.go:81",
                        &format!(
                            "cannot parse {} as int as query context cache size: {e}",
                            crate::gofmt::POINTER
                        ),
                        None,
                    );
                    5
                }
            },
            None => 5,
        };
        if self.qcc.len() as i64 > size {
            if size < 0 {
                // qcc.entries[0:size]: Go panics.
                return Err(Error::Unsupported(godiag::crash::slice_bounds(format!(
                    "[:{size}]"
                ))));
            }
            self.qcc.truncate(size as usize);
        }
        Ok(())
    }

    /// `snowflakeConn.exec` (synchronous, not describe-only, not internal).
    pub fn exec(&mut self, query: &str, args: &[Arg], ctx_sid: Option<i64>) -> Result<Value> {
        let lg = self.rest.logger.clone();
        if self.cfg.log_query_text {
            if !args.is_empty() && self.cfg.log_query_parameters {
                lg.info(
                    "connection.go:101",
                    &format!(
                        "Executing query: {query} with bindings: {}",
                        named_values_v(args)
                    ),
                    ctx_sid,
                );
            } else {
                lg.info(
                    "connection.go:103",
                    &format!("Executing query: {query}"),
                    ctx_sid,
                );
            }
        } else {
            lg.info("connection.go:106", "Executing query", ctx_sid);
        }
        self.sequence += 1;
        let sid = Some(self.rest.tokens().session_id);
        if self.qcc.is_empty() {
            lg.debug("connection.go:235", "empty qcc", None);
        }
        lg.debug("connection.go:132", "parameters: map[]", sid);
        lg.debug(
            "connection.go:141",
            &format!("bindings: {}", bindings_v(args)),
            sid,
        );
        let mut w = JsonWriter::new();
        w.begin_object();
        w.key("sqlText");
        w.string(query);
        w.key("asyncExec");
        w.bool(false);
        w.key("sequenceId");
        w.raw(&self.sequence.to_string());
        w.key("isInternal");
        w.bool(false);
        if !args.is_empty() {
            if self
                .param("client_stage_array_binding_threshold")
                .is_some_and(|_| false)
            {
                // Array binds only: tbls binds scalars.
            }
            w.key("bindings");
            w.begin_object_value();
            // A Go map with keys "1", "2", ...: marshaled in sorted string order.
            let mut keys: Vec<(String, &Arg)> = args
                .iter()
                .enumerate()
                .map(|(i, a)| ((i + 1).to_string(), a))
                .collect();
            keys.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, a) in keys {
                let Arg::Text(s) = a;
                w.key(&k);
                w.begin_object_value();
                w.key("type");
                w.string("TEXT");
                w.key("value");
                w.string(s);
                w.end_object();
            }
            w.end_object();
        }
        self.query_context_json(&mut w);
        w.end_object();
        let body = w.finish().into_bytes();

        let mut headers = get_headers();
        if let Some(sn) = self.param("service_name") {
            set_header(&mut headers, "X-Snowflake-Service", sn);
        }
        let request_id = new_uuid();
        let mut params = Values::new();
        let cfg = RetryCfg::Cfg {
            include_retry_reason: self.cfg.include_retry_reason != Bool::False,
        };
        let data = self.rest.post_query(
            &mut params,
            &mut headers,
            &body,
            self.rest.request_timeout,
            &request_id,
            cfg,
            false,
            sid,
        )?;
        let code_s = field_str(&data, &EXEC_RESPONSE, "code");
        let code = if code_s.is_empty() {
            -1
        } else {
            crate::gostrconv::atoi(&code_s)?
        };
        let success = gojson::field_bool(&data, &EXEC_RESPONSE, "success");
        lg.debug(
            "connection.go:174",
            &format!("Success: {success}, Code: {code}"),
            sid,
        );
        let d = field(&data, &EXEC_RESPONSE, "Data")
            .cloned()
            .unwrap_or(Value::Null);
        if !self.cfg.disable_query_context_cache
            && let Some(Value::String(raw)) = d.get("queryContext")
        {
            // extractQueryContext: json.Unmarshal(data.Data.QueryContext, &queryContext).
            match gojson::unmarshal_typed(raw.as_bytes(), &QUERY_CONTEXT_TYPE) {
                Ok(qc) => {
                    let mut entries = Vec::new();
                    if let Some(Value::Array(a)) = field(&qc, &QUERY_CONTEXT, "entries") {
                        for e in a {
                            entries.push(QcEntry {
                                id: gojson::field_i64(e, &QUERY_CONTEXT_ENTRY, "id"),
                                timestamp: gojson::field_i64(e, &QUERY_CONTEXT_ENTRY, "timestamp"),
                                priority: gojson::field_i64(e, &QUERY_CONTEXT_ENTRY, "priority"),
                                context: gojson::field_str(e, &QUERY_CONTEXT_ENTRY, "context"),
                            });
                        }
                    }
                    self.qcc_add(entries)?;
                }
                Err(e) => {
                    self.rest.logger.error(
                        "connection.go:179",
                        &format!("error while decoding query context: {e}"),
                        Some(self.rest.tokens().session_id),
                    );
                }
            }
        }
        if !gojson::field_bool(&data, &EXEC_RESPONSE, "success") {
            let mut e = SnowflakeError {
                number: -1,
                sql_state: "-1".to_string(),
                message: "an unknown server side error occurred".to_string(),
                query_id: "-1".to_string(),
                include_query_id: false,
            };
            if code != -1 {
                e.number = code;
            }
            let st = field_str(&d, &EXEC_RESPONSE_DATA, "sqlState");
            if !st.is_empty() {
                e.sql_state = st;
            }
            let msg = field_str(&data, &EXEC_RESPONSE, "message");
            if !msg.is_empty() {
                e.message = msg;
            }
            let qid = field_str(&d, &EXEC_RESPONSE_DATA, "queryId");
            if !qid.is_empty() {
                e.query_id = qid;
            }
            return Err(e.into());
        }
        lg.debug(
            "connection.go:209",
            &format!(
                "Exec/Query: queryId={} SUCCESS with total={}, returned={} ",
                field_str(&d, &EXEC_RESPONSE_DATA, "queryId"),
                gojson::field_i64(&d, &EXEC_RESPONSE_DATA, "total"),
                gojson::field_i64(&d, &EXEC_RESPONSE_DATA, "returned")
            ),
            sid,
        );
        let pv = field(&d, &EXEC_RESPONSE_DATA, "parameters");
        let params = auth::parameters(pv);
        let sharp = if lg.enabled(crate::log::TRACE) {
            auth::parameters_sharp(pv)
        } else {
            String::new()
        };
        let conn_sid = Some(self.session_id);
        self.populate_session_parameters(&params, &sharp, conn_sid);
        Ok(d)
    }

    /// `snowflakeConn.Ping`.
    pub fn ping(&mut self) -> Result<()> {
        self.rest.logger.debug("connection.go:506", "Ping", None);
        self.exec("SELECT 1", &[], None).map(|_| ())
    }

    /// `snowflakeConn.QueryContext` → `queryContextInternal`, rows materialized.
    pub fn query(&mut self, query: &str, args: &[Arg]) -> Result<Rows> {
        let sid = Some(self.rest.tokens().session_id);
        self.rest
            .logger
            .debug("connection.go:442", "QueryContextInternal", sid);
        let d = match self.exec(query, args, sid) {
            Ok(d) => d,
            Err(Error::Go(m)) => {
                self.rest
                    .logger
                    .error("connection.go:448", &format!("error: {m}"), sid);
                return Err(Error::Go(m));
            }
            Err(e) => return Err(e),
        };
        self.rows(&d, sid)
    }

    fn rows(&mut self, d: &Value, sid: Option<i64>) -> Result<Rows> {
        let lg = self.rest.logger.clone();
        let rowtype: Vec<Column> = match field(d, &EXEC_RESPONSE_DATA, "rowtype") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|r| Column {
                    name: field_str(r, &ROW_TYPE, "name"),
                    r#type: field_str(r, &ROW_TYPE, "type"),
                    fields: match field(r, &ROW_TYPE, "fields") {
                        Some(Value::Array(f)) => f.len(),
                        _ => 0,
                    },
                    scale: gojson::field_i64(r, &ROW_TYPE, "scale"),
                })
                .collect(),
            _ => Vec::new(),
        };
        let stype = gojson::field_i64(d, &EXEC_RESPONSE_DATA, "statementTypeId");
        if stype == 0x1000 && rowtype.is_empty() {
            // isMultiStmt reads data.RowType[0].
            return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0)));
        }
        if (stype == 0x1000
            && rowtype
                .first()
                .is_some_and(|c| c.name == "multiple statement execution"))
            || stype == 0xA000
        {
            // tbls sends one statement per request and never sets MULTI_STATEMENT_COUNT,
            // so Snowflake cannot answer with a multi-statement result.
            return Err(crate::errors::internal("multi-statement result"));
        }
        let query_id = field_str(d, &EXEC_RESPONSE_DATA, "queryId");
        let format = field_str(d, &EXEC_RESPONSE_DATA, "queryResultFormat");
        let arrow = format == "arrow";
        let format_name = if arrow { "arrow" } else { "json" };
        let session = crate::convert::Session {
            timezone: self.param("timezone"),
        };
        let metas: Vec<crate::convert::ColumnMeta> = rowtype
            .iter()
            .map(|c| crate::convert::ColumnMeta {
                r#type: c.r#type.clone(),
                fields: c.fields,
                scale: c.scale,
            })
            .collect();
        let mut out = Rows {
            columns: rowtype.clone(),
            rows: Vec::new(),
            err: None,
            events: Vec::new(),
            close_event: Some(crate::log::LogEvent {
                level: crate::log::DEBUG,
                source: "rows.go:84",
                msg: "Rows.Close".into(),
                session_id: Some(self.session_id),
            }),
            logger: lg.clone(),
            emitted: std::cell::Cell::new(0),
            closed: std::cell::Cell::new(false),
            columns_event: lg.enabled(crate::log::DEBUG).then(|| crate::log::LogEvent {
                level: crate::log::DEBUG,
                source: "rows.go:147",
                msg: "Rows.Columns".into(),
                session_id: sid,
            }),
        };
        let dbg = lg.enabled(crate::log::DEBUG);
        // The first `Next` asks for the columns.
        push_event(
            &lg,
            &mut out.events,
            0,
            crate::log::DEBUG,
            "rows.go:147",
            || "Rows.Columns".into(),
            sid,
        );

        // The first chunk: the response's rowset (JSON) or rowsetbase64 (Arrow, decoded by
        // ChunkDownloader.start at query time).
        let mut first: Vec<Vec<Option<String>>> = Vec::new();
        if let Some(Value::Array(rs)) = field(d, &EXEC_RESPONSE_DATA, "rowset") {
            for r in rs {
                match r {
                    Value::Array(cells) => first.push(
                        cells
                            .iter()
                            .map(|c| c.as_str().map(str::to_string))
                            .collect(),
                    ),
                    _ => first.push(Vec::new()),
                }
            }
        }
        let b64 = field_str(d, &EXEC_RESPONSE_DATA, "rowsetbase64");
        let mut first_converted = false;
        if arrow {
            first = Vec::new();
            if !b64.is_empty() {
                // buildFirstArrowChunk: base64.StdEncoding.DecodeString.
                match crate::gostrconv::b64_decode(b64.as_bytes(), false, true) {
                    Ok(bytes) => {
                        first = match self.arrow_rows(&bytes, &rowtype, None)? {
                            Ok(r) => r,
                            Err(ArrowErr::Reader(m)) => {
                                return Err(go(format!("building first arrow chunk: {m}")));
                            }
                            Err(ArrowErr::Decode(m)) => {
                                return Err(go(format!("decoding arrow chunk: {m}")));
                            }
                        };
                    }
                    Err(e) => {
                        return Err(go(format!("building first arrow chunk: {e}")));
                    }
                }
            }
            first_converted = true;
        }
        let chunks = match field(d, &EXEC_RESPONSE_DATA, "chunks") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let n = chunks.len();
        let urls: Vec<String> = chunks.iter().map(|c| field_str(c, &CHUNK, "url")).collect();
        let mut fetcher = Fetcher {
            lg: lg.clone(),
            sid,
            n,
            arrow,
            format_name,
            urls: urls.clone(),
            row_counts: chunks
                .iter()
                .map(|c| gojson::field_i64(c, &CHUNK, "rowCount"))
                .collect(),
            sizes: chunks
                .iter()
                .map(|c| gojson::field_i64(c, &CHUNK, "uncompressedSize"))
                .collect(),
            outcomes: vec![None; n],
            errors: std::collections::VecDeque::new(),
            error_counter: 0,
            next_schedule: 0,
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut chunk_header_given = false;
        if n > 0 {
            let qrmk = field_str(d, &EXEC_RESPONSE_DATA, "qrmk");
            let chunk_headers: Vec<(String, String)> =
                match field(d, &EXEC_RESPONSE_DATA, "chunkHeaders") {
                    Some(Value::Object(m)) => m
                        .iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect(),
                    _ => Vec::new(),
                };
            chunk_header_given = !chunk_headers.is_empty();
            headers = chunk_headers;
            if !chunk_header_given {
                headers = vec![
                    (
                        "x-amz-server-side-encryption-customer-algorithm".to_string(),
                        "AES256".to_string(),
                    ),
                    (
                        "x-amz-server-side-encryption-customer-key".to_string(),
                        qrmk,
                    ),
                ];
            }
            // ChunkDownloader.start: the workers, the chunk list, the first downloads.
            let mut workers: i64 = 10;
            if let Some(v) = self.param("client_prefetch_threads") {
                match crate::gostrconv::atoi(&v) {
                    Ok(w) => workers = w,
                    Err(_) => lg.warn(
                        "chunk_downloader.go:120",
                        &format!("invalid value for CLIENT_PREFETCH_THREADS: {v}"),
                        None,
                    ),
                }
            }
            if workers <= 0 {
                lg.warn(
                    "chunk_downloader.go:125",
                    &format!(
                        "invalid value for CLIENT_PREFETCH_THREADS: {workers}. It should be a positive integer. Defaulting to 10"
                    ),
                    None,
                );
                workers = 10;
            }
            lg.debug(
                "chunk_downloader.go:129",
                &format!("chunkDownloadWorkers: {workers}"),
                sid,
            );
            let total: i64 = fetcher.sizes.iter().sum();
            lg.debug(
                "chunk_downloader.go:130",
                &format!("chunks: {n}, total bytes: {total}"),
                sid,
            );
            #[allow(clippy::needless_range_loop)]
            for i in 0..n {
                lg.debug(
                    "chunk_downloader.go:138",
                    &format!(
                        "Result Format: {format_name}, add chunk to channel ChunksChan: {}, URL: {}, RowCount: {}, UncompressedSize: {}, ChunkResultFormat: {format}",
                        i + 1,
                        urls[i],
                        fetcher.row_counts[i],
                        fetcher.sizes[i]
                    ),
                    sid,
                );
            }
            for _ in 0..(workers as usize).min(n) {
                self.schedule(&mut fetcher, &headers, chunk_header_given, &rowtype, None)?;
            }
        }

        // The reader: the first chunk, then each downloaded chunk in order.
        let mut prev: Vec<Option<String>> = vec![None; rowtype.len()];
        let mut batch = first;
        let mut batch_converted = first_converted;
        let mut k: usize = 0; // the next chunk index the reader will wait for
        loop {
            for r in batch {
                let pos = out.rows.len();
                let row = if batch_converted {
                    fill_row(r, &mut prev)
                } else {
                    if r.len() > rowtype.len() {
                        // stringToValue reads getRowType()[i] past the row type.
                        return Err(Error::Unsupported(godiag::crash::index_out_of_range(
                            rowtype.len(),
                            rowtype.len(),
                        )));
                    }
                    let mut row = Vec::with_capacity(rowtype.len());
                    for (i, cell) in r.into_iter().enumerate() {
                        let meta = metas.get(i).cloned().unwrap_or_default();
                        match cell {
                            None => {
                                push_event(
                                    &lg,
                                    &mut out.events,
                                    pos,
                                    crate::log::DEBUG,
                                    "converter.go:969",
                                    || {
                                        format!(
                                            "snowflake data type: {}, raw value: nil",
                                            meta.r#type
                                        )
                                    },
                                    None,
                                );
                                row.push(None);
                            }
                            Some(v) => {
                                let (res, evs) = crate::log::collect(dbg, || {
                                    crate::convert::json_cell(&meta, &v, &session)
                                });
                                for e in evs {
                                    out.events.push((pos, e));
                                }
                                match res {
                                    Ok(s) => row.push(Some(s)),
                                    Err(Error::Go(m)) => {
                                        out.err = Some(go(m));
                                        return Ok(out);
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                    }
                    fill_row(row, &mut prev)
                };
                out.rows.push(row);
            }
            // ChunkDownloader.next: the next chunk.
            if k >= n {
                break;
            }
            let pos = out.rows.len();
            let got = match self.wait_chunk(
                &mut fetcher,
                k,
                pos,
                &mut out.events,
                &headers,
                chunk_header_given,
                &rowtype,
            )? {
                Ok(b) => b,
                Err(e) => {
                    out.err = Some(go(format!("checking for error: {e}")));
                    return Ok(out);
                }
            };
            // kick off the next download
            self.schedule(
                &mut fetcher,
                &headers,
                chunk_header_given,
                &rowtype,
                Some((pos, &mut out.events)),
            )?;
            batch = got;
            batch_converted = arrow;
            k += 1;
        }
        let pos = out.rows.len();
        push_event(
            &lg,
            &mut out.events,
            pos,
            crate::log::DEBUG,
            "chunk_downloader.go:239",
            || "no more data".into(),
            sid,
        );
        push_event(
            &lg,
            &mut out.events,
            pos,
            crate::log::DEBUG,
            "rows.go:259",
            || format!("[queryId: {query_id}] Rows.HasNextResultSet: false"),
            sid,
        );
        Ok(out)
    }

    /// `snowflakeChunkDownloader.schedule`: the next chunk of the list downloads (Go starts
    /// a goroutine; here the download runs now, which is one of Go's orders), or the
    /// `Processed` line when none is left. `at`: the reader position its lines belong to
    /// (`None`: at query time).
    fn schedule(
        &self,
        f: &mut Fetcher,
        headers: &[(String, String)],
        chunk_header_given: bool,
        rowtype: &[Column],
        at: Option<(usize, &mut Vec<(usize, crate::log::LogEvent)>)>,
    ) -> Result<()> {
        let timer = Instant::now();
        let mut sink = at;
        if f.next_schedule < f.n {
            let idx = f.next_schedule;
            f.next_schedule += 1;
            log_at(
                &f.lg,
                &mut sink,
                crate::log::INFO,
                "chunk_downloader.go:153",
                format!("schedule chunk: {}", idx + 1),
                f.sid,
            );
            let o = self.download(f, idx, headers, chunk_header_given, rowtype, &mut sink)?;
            f.outcomes[idx] = Some(o);
        } else {
            let elapsed = timer.elapsed().as_nanos() as f64;
            let avg = if f.n > 0 { elapsed / f.n as f64 } else { 0.0 };
            log_at(
                &f.lg,
                &mut sink,
                crate::log::INFO,
                "chunk_downloader.go:167",
                format!(
                    "Processed {} chunks. It took {} ms, average chunk processing time: {} ms",
                    f.n,
                    crate::gofmt::dur(timer.elapsed().as_nanos() as i64),
                    crate::gofmt::float_v(avg)
                ),
                f.sid,
            );
        }
        Ok(())
    }

    /// `downloadChunk(idx)`: its log lines, and the rows or the error queued for the reader.
    fn download(
        &self,
        f: &mut Fetcher,
        idx: usize,
        headers: &[(String, String)],
        chunk_header_given: bool,
        rowtype: &[Column],
        sink: &mut Option<(usize, &mut Vec<(usize, crate::log::LogEvent)>)>,
    ) -> Result<std::result::Result<Vec<Vec<Option<String>>>, String>> {
        let lg = f.lg.clone();
        let sid = f.sid;
        log_at(
            &lg,
            sink,
            crate::log::INFO,
            "chunk_downloader.go:395",
            format!("download start chunk: {}", idx + 1),
            sid,
        );
        let timer = Instant::now();
        // The download's own lines (retries, conversions) go where the reader is.
        let (o, evs) = crate::log::collect(sink.is_some(), || {
            if chunk_header_given {
                lg.debug("chunk_downloader.go:413", "chunk header is provided.", sid);
                // Go ranges over a map (random order): sorted here (D8).
                let mut keys: Vec<&String> = headers.iter().map(|(k, _)| k).collect();
                keys.sort();
                for k in keys {
                    lg.debug(
                        "chunk_downloader.go:415",
                        &format!("adding header: {k}"),
                        sid,
                    );
                }
            }
            self.fetch_chunk(
                idx,
                &f.urls[idx],
                headers,
                f.arrow,
                rowtype,
                f.row_counts[idx],
                f.sizes[idx],
            )
        });
        let o = o?;
        if let Some((pos, ev)) = sink.as_mut() {
            for e in evs {
                ev.push((*pos, e));
            }
        }
        if let Err(e) = &o {
            log_at(
                &lg,
                sink,
                crate::log::ERROR,
                "chunk_downloader.go:400",
                format!(
                    "failed to extract HTTP response body. URL: {}, err: {e}",
                    f.urls[idx]
                ),
                sid,
            );
            f.errors.push_back((idx, e.clone()));
        }
        log_at(
            &lg,
            sink,
            crate::log::DEBUG,
            "chunk_downloader.go:407",
            format!(
                "\u{201c}Processed {} chunk {} out of {}. It took {} ms. Chunk size: {}, rows: {}\u{201d}.",
                f.format_name,
                idx + 1,
                f.n,
                crate::gofmt::dur(timer.elapsed().as_nanos() as i64),
                f.sizes[idx],
                f.row_counts[idx]
            ),
            None,
        );
        Ok(o)
    }

    /// The reader waiting for chunk `k` (`snowflakeChunkDownloader.next`'s loop): each
    /// queued download error is retried (`checkErrorRetry`, at most 5 retries per result)
    /// until chunk `k` is there; `Err(text)` is the error that ends `Next`.
    #[allow(clippy::too_many_arguments)]
    fn wait_chunk(
        &self,
        f: &mut Fetcher,
        k: usize,
        pos: usize,
        events: &mut Vec<(usize, crate::log::LogEvent)>,
        headers: &[(String, String)],
        chunk_header_given: bool,
        rowtype: &[Column],
    ) -> Result<std::result::Result<Vec<Vec<Option<String>>>, String>> {
        let lg = f.lg.clone();
        let sid = f.sid;
        loop {
            if let Some(Ok(rows)) = f.outcomes.get(k).cloned().flatten() {
                push_event(
                    &lg,
                    events,
                    pos,
                    crate::log::DEBUG,
                    "chunk_downloader.go:230",
                    || format!("ready: chunk {}", k + 1),
                    sid,
                );
                return Ok(Ok(rows));
            }
            push_event(
                &lg,
                events,
                pos,
                crate::log::DEBUG,
                "chunk_downloader.go:218",
                || format!("waiting for chunk idx: {}/{}", k + 1, f.n),
                sid,
            );
            let Some((idx, e)) = f.errors.pop_front() else {
                // Nothing downloads and nothing failed: Go waits for ever. Not reachable
                // here: every scheduled download has finished with rows or an error.
                return Err(crate::errors::internal(
                    "waiting for a chunk that is not downloading",
                ));
            };
            if f.error_counter >= 5 {
                push_event(
                    &lg,
                    events,
                    pos,
                    crate::log::WARN,
                    "chunk_downloader.go:179",
                    || format!("chunk idx: {idx}, err: {e}. no further retry"),
                    sid,
                );
                return Ok(Err(e));
            }
            f.error_counter += 1;
            let counter = f.error_counter;
            push_event(
                &lg,
                events,
                pos,
                crate::log::WARN,
                "chunk_downloader.go:191",
                || format!("chunk idx: {idx}, err: {e}. retrying ({counter}/5)..."),
                sid,
            );
            let mut sink = Some((pos, &mut *events));
            let o = self.download(f, idx, headers, chunk_header_given, rowtype, &mut sink)?;
            f.outcomes[idx] = Some(o);
        }
    }

    /// `downloadChunk` of chunk `idx`: its rows, or the error text gosnowflake logs
    /// (`getting chunk: ...`, the 262000 error, `peeking for gzip magic bytes: ...`,
    /// `decoding json: ...`).
    #[allow(clippy::too_many_arguments)]
    fn fetch_chunk(
        &self,
        idx: usize,
        url: &str,
        headers: &[(String, String)],
        arrow: bool,
        rowtype: &[Column],
        row_count: i64,
        size: i64,
    ) -> Result<std::result::Result<Vec<Vec<Option<String>>>, String>> {
        let lg = self.rest.logger.clone();
        let sid = Some(self.rest.tokens().session_id);
        let u = match datasource_rs::neturl::parse(url) {
            Ok(u) => u,
            Err(datasource_rs::Error::Go(m)) => {
                return Ok(Err(format!("getting chunk: failed to parse URL: {m}")));
            }
            Err(datasource_rs::Error::Unsupported(r)) => return Err(Error::Unsupported(r)),
        };
        let resp = match self.rest.execute(
            "GET",
            u,
            headers,
            &|| Ok(Vec::new()),
            self.rest.request_timeout,
            self.rest.max_retry_count,
            self.rest.client_timeout,
            RetryCfg::Cfg {
                include_retry_reason: self.cfg.include_retry_reason != Bool::False,
            },
            sid,
        ) {
            Ok(r) => r,
            Err(Error::Go(m)) => return Ok(Err(format!("getting chunk: {m}"))),
            Err(e) => return Err(e),
        };
        lg.debug(
            "chunk_downloader.go:434",
            &format!("response returned chunk: {} for URL: {url}", idx + 1),
            sid,
        );
        if resp.status != 200 {
            if let Some(Error::Go(m)) = &resp.body_err {
                lg.error(
                    "chunk_downloader.go:438",
                    &format!("reading response body: {m}"),
                    sid,
                );
            }
            if lg.enabled(crate::log::DEBUG) {
                lg.debug(
                    "chunk_downloader.go:440",
                    &format!(
                        "HTTP: {}, URL: {url}, Header: {}, Body: {}",
                        resp.status,
                        header_map_v(&resp.headers),
                        crate::gofmt::bytes_v(&resp.body)
                    ),
                    sid,
                );
            }
            return Ok(Err(SnowflakeError::with_state(
                crate::errors::ERR_FAILED_TO_GET_CHUNK,
                crate::errors::SQL_STATE_CONNECTION_FAILURE,
                format!("failed to get a chunk of result sets. idx: {idx}"),
            )
            .text()));
        }
        let body = &resp.body;
        // bufio.Peek(2): fewer bytes means the read error (EOF at the end).
        if body.len() < 2 {
            return Ok(Err(match &resp.body_err {
                Some(Error::Go(m)) => format!("peeking for gzip magic bytes: {m}"),
                Some(u) => return Err(u.clone()),
                None => "peeking for gzip magic bytes: EOF".to_string(),
            }));
        }
        // A gzip body (gzip.NewReader over the buffered body): what it inflates before an
        // error, and the error the decoder then reads (Go's gzip/flate texts; a body read
        // error where the gzip stream needed more bytes).
        let (data, gz_err): (Vec<u8>, Option<Error>) = if body[0] == 0x1f && body[1] == 0x8b {
            let (out, err) = crate::transport::gunzip_go(body);
            match err {
                None => (out, resp.body_err.clone()),
                Some(crate::transport::GzErr::Header(m)) => {
                    let m = match (&resp.body_err, m == "unexpected EOF") {
                        (Some(Error::Go(e)), true) => e.clone(),
                        _ => m,
                    };
                    return Ok(Err(format!("creating gzip reader: {m}")));
                }
                Some(crate::transport::GzErr::Truncated) => (
                    out,
                    Some(
                        resp.body_err
                            .clone()
                            .unwrap_or_else(|| go("unexpected EOF")),
                    ),
                ),
                Some(crate::transport::GzErr::Data(m)) => (out, Some(go(m))),
            }
        } else {
            (body.clone(), resp.body_err.clone())
        };
        if arrow {
            let body_err = match &gz_err {
                None => None,
                Some(Error::Go(m)) => Some(m.as_str()),
                Some(u) => return Err(u.clone()),
            };
            let start = Instant::now();
            let r = match self.arrow_rows(&data, rowtype, body_err)? {
                Ok(rows) => Ok(rows),
                Err(ArrowErr::Reader(m)) => Err(format!("creating ipc reader: {m}")),
                Err(ArrowErr::Decode(m)) => Err(format!("decoding arrow chunk: {m}")),
            };
            if r.is_ok() {
                log_decoded(&lg, row_count, size, start, idx, sid);
            }
            return Ok(r);
        }
        let start = Instant::now();
        let r = json_chunk_rows(&data, gz_err.as_ref())?;
        if r.is_ok() {
            log_decoded(&lg, row_count, size, start, idx, sid);
        }
        Ok(r)
    }

    /// `ipc.NewReader` + `decodeArrowChunk`: every column of every record batch through
    /// `arrowToValue`, then (as `rows.Next` + `Scan` do) to strings. `body_err`: the error
    /// after the bytes received (`None`: the stream ended cleanly).
    fn arrow_rows(
        &self,
        bytes: &[u8],
        rowtype: &[Column],
        body_err: Option<&str>,
    ) -> Result<std::result::Result<Vec<Vec<Option<String>>>, ArrowErr>> {
        let stream = match crate::arrow::read_stream(bytes, body_err)? {
            Ok(s) => s,
            Err(m) => return Ok(Err(ArrowErr::Reader(m))),
        };
        let lg = self.rest.logger.clone();
        let session = crate::convert::Session {
            timezone: self.param("timezone"),
        };
        let metas: Vec<crate::convert::ColumnMeta> = rowtype
            .iter()
            .map(|c| crate::convert::ColumnMeta {
                r#type: c.r#type.clone(),
                fields: c.fields,
                scale: c.scale,
            })
            .collect();
        // decodeArrowChunk
        lg.debug("arrow_chunk.go:24", "Arrow Decoder", None);
        let mut rows: Vec<Vec<Option<String>>> = Vec::new();
        for batch in &stream.batches {
            let n = batch.first().map_or(0, crate::arrow::Column::len);
            lg.debug(
                "arrow_chunk.go:32",
                &format!("rows in current record: {n}"),
                None,
            );
            let start = rows.len();
            rows.extend((0..n).map(|_| Vec::with_capacity(batch.len())));
            for (k, col) in batch.iter().enumerate() {
                // rowType[colIdx]: Go indexes the row type with the record's columns.
                let Some(meta) = metas.get(k) else {
                    return Err(Error::Unsupported(godiag::crash::index_out_of_range(
                        k,
                        metas.len(),
                    )));
                };
                // arrowToValues
                if col.len() != n {
                    return Ok(Err(ArrowErr::Decode(
                        "array interface length mismatch".into(),
                    )));
                }
                lg.debug(
                    "converter.go:1574",
                    &format!(
                        "snowflake data type: {}, arrow data type: {}",
                        meta.r#type,
                        col.ty.go_string()
                    ),
                    None,
                );
                for r in 0..n {
                    let (res, evs) = crate::log::collect(true, || {
                        crate::convert::arrow_cell(meta, col, r, &session)
                    });
                    for e in evs {
                        lg.emit(&e);
                    }
                    match res {
                        Ok(cell) => rows[start + r].push(cell),
                        Err(Error::Go(m)) => return Ok(Err(ArrowErr::Decode(m))),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        lg.debug(
            "arrow_chunk.go:51",
            &format!("The number of chunk rows: {}", rows.len()),
            None,
        );
        if let Some(e) = stream.err {
            return Ok(Err(ArrowErr::Decode(e)));
        }
        Ok(Ok(rows))
    }
}

/// Why an Arrow stream failed: `ipc.NewReader` (reading the schema) or
/// `decodeArrowChunk` (a conversion or a read error after the schema); Go's texts.
enum ArrowErr {
    Reader(String),
    Decode(String),
}

/// `decodeChunk` for JSON: `[` + body + `]` decoded as `[][]*string` by `json.Decoder` in a
/// loop until `io.EOF` (a later value replaces the rows), with Go's syntax and type error
/// texts; a body read error (when the decoder needs bytes past it) is `reading body: ...`;
/// all wrapped in `decoding json: `. A `null` row is a row without cells.
fn json_chunk_rows(
    body: &[u8],
    read_err: Option<&Error>,
) -> Result<std::result::Result<Vec<Vec<Option<String>>>, String>> {
    let mut wrapped = Vec::with_capacity(body.len() + 2);
    wrapped.push(b'[');
    wrapped.extend_from_slice(body);
    let complete = read_err.is_none();
    if complete {
        wrapped.push(b']');
    }
    let read_err_text = || -> Result<String> {
        match read_err {
            Some(Error::Go(e)) => Ok(format!("decoding json: reading body: {e}")),
            Some(u) => Err(u.clone()),
            None => Ok("decoding json: unexpected EOF".to_string()),
        }
    };
    let mut out: Vec<Vec<Option<String>>> = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = &wrapped[pos..];
        if rest
            .iter()
            .all(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        {
            // io.EOF (or the body's read error when it ended early).
            if complete {
                return Ok(Ok(out));
            }
            return Ok(Err(read_err_text()?));
        }
        let (start, end) = match gojsonc::decoder_first_value(rest) {
            Ok(r) => r,
            Err(m) if !complete && (m == "unexpected EOF" || m == "EOF") => {
                return Ok(Err(read_err_text()?));
            }
            Err(m) => return Ok(Err(format!("decoding json: {m}"))),
        };
        let node = gojsonc::parse_valid(&rest[start..end]);
        pos += end;
        let kind = |n: &gojsonc::Node| n.value_name();
        let top = kind(&node);
        let rows = match node.kind {
            gojsonc::Kind::Array(rows) => rows,
            gojsonc::Kind::Null => Vec::new(),
            _ => {
                return Ok(Err(format!(
                    "decoding json: json: cannot unmarshal {top} into Go value of type [][]*string"
                )));
            }
        };
        let mut value = Vec::with_capacity(rows.len());
        let mut first: Option<String> = None;
        for (i, r) in rows.into_iter().enumerate() {
            match r.kind {
                gojsonc::Kind::Array(cells) => {
                    let mut row = Vec::with_capacity(cells.len());
                    for (j, c) in cells.iter().enumerate() {
                        match &c.kind {
                            gojsonc::Kind::Null => row.push(None),
                            gojsonc::Kind::String(s) => row.push(Some(s.clone())),
                            _ => {
                                first.get_or_insert_with(|| {
                                    format!(
                                        "json: cannot unmarshal {} into .{i}.{j} of type string",
                                        kind(c)
                                    )
                                });
                                row.push(None);
                            }
                        }
                    }
                    value.push(row);
                }
                // A null row: a nil []*string.
                gojsonc::Kind::Null => value.push(Vec::new()),
                _ => {
                    first.get_or_insert_with(|| {
                        format!(
                            "json: cannot unmarshal {} into .{i} of type []*string",
                            kind(&r)
                        )
                    });
                }
            }
        }
        if let Some(e) = first {
            return Ok(Err(format!("decoding json: {e}")));
        }
        out = value;
    }
}

/// The chunk downloader's state (`snowflakeChunkDownloader`): the downloads made, the errors
/// queued for the reader (`ChunksError`), the retries counted.
struct Fetcher {
    lg: crate::log::Logger,
    sid: Option<i64>,
    n: usize,
    arrow: bool,
    format_name: &'static str,
    urls: Vec<String>,
    row_counts: Vec<i64>,
    sizes: Vec<i64>,
    #[allow(clippy::type_complexity)]
    outcomes: Vec<Option<std::result::Result<Vec<Vec<Option<String>>>, String>>>,
    errors: std::collections::VecDeque<(usize, String)>,
    error_counter: u32,
    next_schedule: usize,
}

/// A log line the reader writes at row `pos` (kept when its level is on).
fn push_event(
    lg: &crate::log::Logger,
    events: &mut Vec<(usize, crate::log::LogEvent)>,
    pos: usize,
    level: i64,
    source: &'static str,
    msg: impl FnOnce() -> String,
    sid: Option<i64>,
) {
    if lg.enabled(level) {
        events.push((
            pos,
            crate::log::LogEvent {
                level,
                source,
                msg: msg(),
                session_id: sid,
            },
        ));
    }
}

/// A line written now (`sink` none) or kept at the reader's position.
fn log_at(
    lg: &crate::log::Logger,
    sink: &mut Option<(usize, &mut Vec<(usize, crate::log::LogEvent)>)>,
    level: i64,
    source: &'static str,
    msg: String,
    sid: Option<i64>,
) {
    match sink {
        Some((pos, ev)) => push_event(lg, ev, *pos, level, source, || msg, sid),
        None => lg.log(level, source, &msg, sid),
    }
}

/// `rows.Next(dest)` into database/sql's reused `dest`: the row's values, and the previous
/// row's values (nil at first) where the row has fewer cells than the row type.
fn fill_row(r: Vec<Option<String>>, prev: &mut [Option<String>]) -> Vec<Option<String>> {
    for (i, v) in r.into_iter().enumerate() {
        if let Some(slot) = prev.get_mut(i) {
            *slot = v;
        }
    }
    prev.to_vec()
}

/// `decodeChunk`'s line after a chunk decoded.
fn log_decoded(
    lg: &crate::log::Logger,
    rows: i64,
    size: i64,
    start: Instant,
    idx: usize,
    sid: Option<i64>,
) {
    lg.debug(
        "chunk_downloader.go:531",
        &format!(
            "decoded {rows} rows w/ {size} bytes in {} (chunk {})",
            crate::gofmt::dur(start.elapsed().as_nanos() as i64),
            idx + 1
        ),
        sid,
    );
}

/// `%v` of an `http.Header`: `map[Key:[v] ...]`, canonical keys sorted.
fn header_map_v(h: &[(String, String)]) -> String {
    let mut m: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (k, v) in h {
        m.entry(gohttp::http::canonical_header_key(k))
            .or_default()
            .push(v.clone());
    }
    let parts: Vec<String> = m
        .iter()
        .map(|(k, v)| format!("{k}:{}", crate::gofmt::strings_v(v)))
        .collect();
    format!("map[{}]", parts.join(" "))
}

/// `%v` of the `[]driver.NamedValue` of a query (`{Name Ordinal Value}`).
fn named_values_v(args: &[Arg]) -> String {
    let parts: Vec<String> = args
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let Arg::Text(s) = a;
            format!("{{ {} {s}}}", i + 1)
        })
        .collect();
    format!("[{}]", parts.join(" "))
}

/// `%v` of `execRequest.Bindings` (`map[string]bindingValue`, keys sorted; the value is a
/// `*string`, whose address Go prints: a fixed one here).
fn bindings_v(args: &[Arg]) -> String {
    let mut keys: Vec<String> = (1..=args.len()).map(|i| i.to_string()).collect();
    keys.sort();
    let parts: Vec<String> = keys
        .iter()
        .map(|k| format!("{k}:{{TEXT {}  <nil>}}", crate::gofmt::POINTER))
        .collect();
    format!("map[{}]", parts.join(" "))
}

/// An error value that cannot occur here (`atoi` returns Go errors only).
fn return_err_ignored(_e: Error) {}

/// `heartbeat.heartbeatMain`.
fn heartbeat_main(rest: &Rest) -> Result<()> {
    let mut params = Values::new();
    params.insert("requestId".to_string(), vec![new_uuid()]);
    params.insert("request_guid".to_string(), vec![new_uuid()]);
    let mut headers = get_headers();
    let t = rest.tokens();
    let sid = Some(t.session_id);
    rest.logger.info("heartbeat.go:88", "Heartbeating!", sid);
    set_header(
        &mut headers,
        "Authorization",
        format!("Snowflake Token=\"{}\"", t.token),
    );
    let url = rest.full_url(HEARTBEAT_PATH, Some(&params));
    // FuncPost with context.Background(): no session id on the retry lines.
    let resp = rest.post(
        url.clone(),
        &headers,
        Vec::new(),
        rest.request_timeout,
        RetryCfg::Nil,
        None,
    )?;
    if resp.status == 200 {
        if rest.logger.enabled(crate::log::DEBUG) {
            rest.logger.debug(
                "heartbeat.go:103",
                &format!("heartbeatMain: resp: {}", response_v(&resp, &url)),
                sid,
            );
        }
        let respd = match crate::rest::decode_resp(&resp, &crate::responses::EXEC_RESPONSE_TYPE) {
            Ok(v) => v,
            Err(Error::Go(m)) => {
                rest.logger.error(
                    "heartbeat.go:107",
                    &format!("failed to decode heartbeat response JSON. err: {m}"),
                    sid,
                );
                return Err(go(m));
            }
            Err(e) => return Err(e),
        };
        if field_str(&respd, &EXEC_RESPONSE, "code") == crate::errors::SESSION_EXPIRED_CODE {
            rest.logger.info(
                "heartbeat.go:111",
                "Snowflake returned 'session expired', trying to renew expired token.",
                sid,
            );
            rest.renew_expired_session_token(rest.request_timeout, &t.token)?;
        }
        return Ok(());
    }
    rest.read_body_or_log(&resp, "heartbeat.go:121", sid)?;
    rest.log_http_failure(
        "heartbeat.go:124",
        "heartbeat.go:125",
        &resp,
        &url,
        sid,
        true,
    );
    Err(SnowflakeError::with_state(
        crate::errors::ERR_FAILED_TO_HEARTBEAT,
        crate::errors::SQL_STATE_CONNECTION_FAILURE,
        "Failed to heartbeat.",
    )
    .into())
}

/// `%v` of the `*http.Response` (Go prints its pointers' addresses: fixed ones here).
fn response_v(resp: &crate::transport::HttpResponse, url: &datasource_rs::neturl::Url) -> String {
    let cl = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(-1);
    let te = if resp
        .header("Transfer-Encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        "[chunked]"
    } else {
        "[]"
    };
    let tls = if url.scheme == "https" {
        crate::gofmt::POINTER
    } else {
        "<nil>"
    };
    format!(
        "&{{{} {} HTTP/1.1 1 1 {} {} {cl} {te} false false map[] {} {tls}}}",
        resp.status_text,
        resp.status,
        header_map_v(&resp.headers),
        crate::gofmt::POINTER,
        crate::gofmt::POINTER
    )
}
