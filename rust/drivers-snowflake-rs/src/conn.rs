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
use crate::errors::{Error, Result, SnowflakeError, go, unsupported};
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

/// `initEasyLogging`: a client configuration file turns on file logging (not ported).
fn check_easy_logging(cfg: &Config) -> Result<()> {
    if !cfg.client_config_file.is_empty() {
        return Err(unsupported("clientConfigFile (easy logging)"));
    }
    if std::env::var_os("SF_CLIENT_CONFIG_FILE").is_some_and(|v| !v.is_empty()) {
        return Err(unsupported("SF_CLIENT_CONFIG_FILE (easy logging)"));
    }
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(d) = exe.parent()
    {
        dirs.push(d.to_path_buf());
    }
    if let Some(h) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        dirs.push(std::path::PathBuf::from(h));
    }
    for d in dirs {
        let p = d.join("sf_client_config.json");
        match std::fs::metadata(&p) {
            Ok(_) => {
                return Err(unsupported(format!(
                    "{} exists (gosnowflake easy logging)",
                    p.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(unsupported(format!("cannot stat {}", p.display()))),
        }
    }
    Ok(())
}

/// `createTransport`'s checks, in Go's order: the OCSP/CRL conflict, then the minimum TLS
/// version (checked when the transport is built); CRL and OCSP are `crate::crl` and
/// `crate::ocsp`.
fn check_transport(cfg: &Config) -> Result<()> {
    let ocsp = config::ocsp_enabled(cfg);
    let crl = cfg.cert_revocation_check_mode != CertRevocationCheckMode::Disabled;
    if ocsp && crl {
        return Err(go(
            "both OCSP and CRL cannot be enabled at the same time, please disable one of them",
        ));
    }
    if cfg.connection_diagnostics_enabled {
        return Err(unsupported(
            "connectionDiagnosticsEnabled (exits the process)",
        ));
    }
    Ok(())
}

impl Conn {
    /// `SnowflakeDriver.OpenWithConfig` for a configuration `ParseDSN` +
    /// `FillMissingConfigParameters` produced.
    pub fn open(mut cfg: Config, opts: &crate::Options) -> Result<Conn> {
        let started = Instant::now();
        config::validate(&cfg)?;
        // `logger.SetLogLevel(config.Tracing)` (user-configurable logging, ADR-019).
        if !cfg.tracing.is_empty() {
            match crate::log::parse_tracing(&cfg.tracing) {
                crate::log::Tracing::Unknown(e) => return Err(go(e)),
                crate::log::Tracing::Verbose => {
                    return Err(unsupported(
                        "tracing=trace/debug/info/warn: gosnowflake's info and debug lines are not reproduced",
                    ));
                }
                t => crate::log::set_tracing_level(&t),
            }
        }
        auth::check_supported(&cfg)?;
        auth::apply_auth_defaults(&mut cfg);
        check_easy_logging(&cfg)?;
        check_transport(&cfg)?;
        let transport: Arc<dyn crate::transport::Transport> = match &opts.transport {
            Some(t) => Arc::clone(t),
            None => Arc::new(crate::transport::GoHttp::with_revocation(
                crate::transport::TransportKind::Snowflake,
                crate::transport::DsnProxy::from_config(&cfg).as_ref(),
                crate::crl::revocation_hook(&cfg, &opts.logger)?,
            )?),
        };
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
        conn.populate_session_parameters(&data.parameters);
        // ADR-019: no configureTelemetry / connection telemetry (see the module docs).
        conn.start_heartbeat();
        Ok(conn)
    }

    fn param(&self, k: &str) -> Option<String> {
        match self.sync_params.lock() {
            Ok(p) => p.get(k).cloned(),
            Err(p) => p.into_inner().get(k).cloned(),
        }
    }

    /// `populateSessionParameters`.
    fn populate_session_parameters(&mut self, params: &[(String, String)]) {
        let mut p = match self.sync_params.lock() {
            Ok(p) => p,
            Err(e) => e.into_inner(),
        };
        for (k, v) in params {
            p.insert(k.to_lowercase(), v.clone());
        }
    }

    fn start_heartbeat(&mut self) {
        if self.param("client_session_keep_alive").as_deref() != Some("true") {
            return;
        }
        let mut interval = Duration::from_secs(3600);
        if let Some(v) = self.param("client_session_keep_alive_heartbeat_frequency")
            && let Ok(n) = crate::gostrconv::atoi(&v)
        {
            interval = if n < 900 {
                Duration::from_secs(900)
            } else if n > 3600 {
                Duration::from_secs(3600)
            } else {
                Duration::from_secs(n as u64)
            };
        }
        let (tx, rx) = mpsc::channel::<()>();
        let rest = Arc::clone(&self.rest);
        let handle = std::thread::spawn(move || {
            loop {
                match rx.recv_timeout(interval) {
                    Err(RecvTimeoutError::Timeout) => {
                        let sid = rest.tokens().session_id;
                        if let Err(Error::Go(m)) = heartbeat_main(&rest) {
                            rest.logger.error(
                                "heartbeat.go:56",
                                &format!("failed to heartbeat: {m}"),
                                Some(sid),
                            );
                        }
                    }
                    _ => return,
                }
            }
        });
        self.heartbeat = Some(Heartbeat {
            stop: tx,
            handle: Some(handle),
        });
    }

    fn stop_heartbeat(&mut self) {
        if let Some(mut h) = self.heartbeat.take() {
            let _ = h.stop.send(());
            if let Some(j) = h.handle.take() {
                let _ = j.join();
            }
        }
    }

    /// `snowflakeConn.Close`.
    pub fn close(mut self) {
        self.stop_heartbeat();
        if !self.cfg.server_session_keep_alive {
            let sid = Some(self.session_id);
            if let Err(Error::Go(m)) = self.rest.close_session(self.rest.request_timeout, sid) {
                self.rest.logger.error(
                    "connection.go:319",
                    &format!("error while closing session: {m}"),
                    sid,
                );
            }
        }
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
    fn qcc_add(&mut self, entries: Vec<QcEntry>) {
        if entries.is_empty() {
            self.qcc.clear();
            return;
        }
        for n in entries {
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
        let size = match self.param("QUERY_CONTEXT_CACHE_SIZE") {
            Some(s) => crate::gostrconv::atoi(&s).unwrap_or(5),
            None => 5,
        };
        if self.qcc.len() as i64 > size {
            self.qcc.truncate(size.max(0) as usize);
        }
    }

    /// `snowflakeConn.exec` (synchronous, not describe-only, not internal).
    pub fn exec(&mut self, query: &str, args: &[Arg]) -> Result<Value> {
        self.sequence += 1;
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
        )?;
        let code_s = field_str(&data, &EXEC_RESPONSE, "code");
        let code = if code_s.is_empty() {
            -1
        } else {
            crate::gostrconv::atoi(&code_s)?
        };
        let d = field(&data, &EXEC_RESPONSE, "Data")
            .cloned()
            .unwrap_or(Value::Null);
        if !self.cfg.disable_query_context_cache
            && let Some(qc) = d.as_object().and_then(|o| {
                o.iter()
                    .rev()
                    .filter(|(k, _)| {
                        gojson::find_field(&EXEC_RESPONSE_DATA, k)
                            .is_some_and(|(n, _)| *n == "queryContext")
                    })
                    .map(|(_, v)| v)
                    .next()
            })
        {
            match gojson::check_type(qc, &QUERY_CONTEXT_TYPE) {
                Ok(()) => {
                    let mut entries = Vec::new();
                    if let Some(Value::Array(a)) = field(qc, &QUERY_CONTEXT, "entries") {
                        for e in a {
                            entries.push(QcEntry {
                                id: gojson::field_i64(e, &QUERY_CONTEXT_ENTRY, "id"),
                                timestamp: gojson::field_i64(e, &QUERY_CONTEXT_ENTRY, "timestamp"),
                                priority: gojson::field_i64(e, &QUERY_CONTEXT_ENTRY, "priority"),
                            });
                        }
                    }
                    self.qcc_add(entries);
                }
                Err(Error::Go(m)) => {
                    self.rest.logger.error(
                        "connection.go:179",
                        &format!("error while decoding query context: {m}"),
                        Some(self.rest.tokens().session_id),
                    );
                }
                Err(e) => return Err(e),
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
        let params = auth::parameters(field(&d, &EXEC_RESPONSE_DATA, "parameters"));
        self.populate_session_parameters(&params);
        Ok(d)
    }

    /// `snowflakeConn.Ping`.
    pub fn ping(&mut self) -> Result<()> {
        self.exec("SELECT 1", &[]).map(|_| ())
    }

    /// `snowflakeConn.QueryContext` → `queryContextInternal`, rows materialized.
    pub fn query(&mut self, query: &str, args: &[Arg]) -> Result<Rows> {
        let sid = Some(self.rest.tokens().session_id);
        let d = match self.exec(query, args) {
            Ok(d) => d,
            Err(Error::Go(m)) => {
                self.rest
                    .logger
                    .error("connection.go:448", &format!("error: {m}"), sid);
                return Err(Error::Go(m));
            }
            Err(e) => return Err(e),
        };
        self.rows(&d)
    }

    fn rows(&mut self, d: &Value) -> Result<Rows> {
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
            return Err(unsupported(
                "SELECT result without row type (gosnowflake panics)",
            ));
        }
        if (stype == 0x1000
            && rowtype
                .first()
                .is_some_and(|c| c.name == "multiple statement execution"))
            || stype == 0xA000
        {
            return Err(unsupported("multi-statement result"));
        }
        let format = field_str(d, &EXEC_RESPONSE_DATA, "queryResultFormat");
        let arrow = format == "arrow";
        let mut rows: Vec<Vec<Option<String>>> = Vec::new();
        if let Some(Value::Array(rs)) = field(d, &EXEC_RESPONSE_DATA, "rowset") {
            for r in rs {
                match r {
                    Value::Array(cells) => rows.push(
                        cells
                            .iter()
                            .map(|c| c.as_str().map(str::to_string))
                            .collect(),
                    ),
                    _ => rows.push(Vec::new()),
                }
            }
        }
        let b64 = field_str(d, &EXEC_RESPONSE_DATA, "rowsetbase64");
        if arrow && !b64.is_empty() {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| unsupported(format!("rowsetbase64: {e}")))?;
            rows = match self.arrow_rows(&bytes, &rowtype, None)? {
                Ok(r) => r,
                Err(ArrowErr::Reader(m)) => {
                    return Err(go(format!("building first arrow chunk: {m}")));
                }
                Err(ArrowErr::Decode(m)) => return Err(go(format!("decoding arrow chunk: {m}"))),
            };
        }
        let chunks = match field(d, &EXEC_RESPONSE_DATA, "chunks") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        if !arrow {
            for r in &rows {
                if r.len() != rowtype.len() {
                    return Err(unsupported(
                        "a JSON row whose width differs from the row type",
                    ));
                }
            }
        }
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
        };
        // rows.Next converts each JSON row as it is read; a conversion error ends Next.
        let convert = |out: &mut Rows, batch: Vec<Vec<Option<String>>>| -> Result<bool> {
            for r in batch {
                if arrow {
                    out.rows.push(r);
                    continue;
                }
                let mut row = Vec::with_capacity(r.len());
                for (i, cell) in r.into_iter().enumerate() {
                    match cell {
                        None => row.push(None),
                        Some(v) => {
                            let meta = metas.get(i).cloned().unwrap_or_default();
                            match crate::convert::json_cell(&meta, &v, &session) {
                                Ok(s) => row.push(Some(s)),
                                Err(Error::Go(m)) => {
                                    out.err = Some(go(m));
                                    return Ok(false);
                                }
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
                out.rows.push(row);
            }
            Ok(true)
        };
        if chunks.is_empty() {
            convert(&mut out, rows)?;
            return Ok(out);
        }
        let qrmk = field_str(d, &EXEC_RESPONSE_DATA, "qrmk");
        let chunk_headers: Vec<(String, String)> =
            match field(d, &EXEC_RESPONSE_DATA, "chunkHeaders") {
                Some(Value::Object(m)) => m
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect(),
                _ => Vec::new(),
            };
        let mut headers = chunk_headers.clone();
        if chunk_headers.is_empty() {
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
        let urls: Vec<String> = chunks.iter().map(|c| field_str(c, &CHUNK, "url")).collect();
        // gosnowflake's chunk downloader: min(CLIENT_PREFETCH_THREADS, chunks) downloads
        // start at once, one more each time the reader takes a chunk; a failed download
        // is logged and retried by the reader while it waits, at most 5 retries per
        // result, then `Next` ends with "checking for error: ...".
        let mut workers = match self.param("client_prefetch_threads") {
            Some(v) => crate::gostrconv::atoi(&v).unwrap_or(10),
            None => 10,
        };
        if workers <= 0 {
            workers = 10;
        }
        let n = urls.len();
        let window = (workers as usize).min(n);
        let sid = Some(self.rest.tokens().session_id);
        #[allow(clippy::type_complexity)]
        let mut outcomes: Vec<
            Option<std::result::Result<Vec<Vec<Option<String>>>, String>>,
        > = vec![None; n];
        for (i, slot) in outcomes.iter_mut().enumerate().take(window) {
            *slot = Some(self.fetch_chunk(i, &urls[i], &headers, arrow, &rowtype)?);
        }
        if outcomes
            .iter()
            .filter(|o| matches!(o, Some(Err(_))))
            .count()
            > 1
        {
            return Err(unsupported(
                "several result chunks failing at once (gosnowflake's concurrent retries)",
            ));
        }
        let log_fail = |url: &str, e: &str| {
            self.rest.logger.error(
                "chunk_downloader.go:400",
                &format!("failed to extract HTTP response body. URL: {url}, err: {e}"),
                sid,
            );
        };
        for (i, o) in outcomes.iter().enumerate() {
            if let Some(Err(e)) = o {
                log_fail(&urls[i], e);
            }
        }
        if !convert(&mut out, rows)? {
            return Ok(out);
        }
        let mut retries = 0;
        let mut failed_once = outcomes.iter().any(|o| matches!(o, Some(Err(_))));
        for k in 0..n {
            let mut outcome = match outcomes[k].take() {
                Some(o) => o,
                None => {
                    let o = self.fetch_chunk(k, &urls[k], &headers, arrow, &rowtype)?;
                    if let Err(e) = &o {
                        if failed_once {
                            return Err(unsupported(
                                "several result chunks failing (gosnowflake's concurrent retries)",
                            ));
                        }
                        failed_once = true;
                        log_fail(&urls[k], e);
                    }
                    o
                }
            };
            let batch = loop {
                match outcome {
                    Ok(b) => break b,
                    Err(e) => {
                        if retries >= 5 {
                            out.err = Some(go(format!("checking for error: {e}")));
                            return Ok(out);
                        }
                        retries += 1;
                        outcome = self.fetch_chunk(k, &urls[k], &headers, arrow, &rowtype)?;
                        if let Err(e) = &outcome {
                            log_fail(&urls[k], e);
                        }
                    }
                }
            };
            if arrow && batch.is_empty() {
                // decodeArrowChunk leaves a nil slice for a chunk without rows, and
                // snowflakeChunkDownloader.next waits for a non-nil chunk forever.
                return Err(unsupported(
                    "an Arrow result chunk without rows (gosnowflake waits for it forever)",
                ));
            }
            // the reader took chunk k: the next download starts.
            if k + window < n && outcomes[k + window].is_none() {
                let j = k + window;
                let o = self.fetch_chunk(j, &urls[j], &headers, arrow, &rowtype)?;
                if let Err(e) = &o {
                    if failed_once {
                        return Err(unsupported(
                            "several result chunks failing (gosnowflake's concurrent retries)",
                        ));
                    }
                    failed_once = true;
                    log_fail(&urls[j], e);
                }
                outcomes[j] = Some(o);
            }
            if !arrow {
                for r in &batch {
                    if r.len() != rowtype.len() {
                        return Err(unsupported(
                            "a JSON row whose width differs from the row type",
                        ));
                    }
                }
            }
            if !convert(&mut out, batch)? {
                return Ok(out);
            }
        }
        Ok(out)
    }

    /// `downloadChunk` of chunk `idx`: its rows, or the error text gosnowflake logs
    /// (`getting chunk: ...`, the 262000 error, `peeking for gzip magic bytes: ...`,
    /// `decoding json: ...`).
    fn fetch_chunk(
        &self,
        idx: usize,
        url: &str,
        headers: &[(String, String)],
        arrow: bool,
        rowtype: &[Column],
    ) -> Result<std::result::Result<Vec<Vec<Option<String>>>, String>> {
        let u = datasource_rs::neturl::parse(url)
            .map_err(|e| unsupported(format!("chunk URL: {e}")))?;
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
        ) {
            Ok(r) => r,
            Err(Error::Go(m)) => return Ok(Err(format!("getting chunk: {m}"))),
            Err(e) => return Err(e),
        };
        if resp.status != 200 {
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
        let data = if body[0] == 0x1f && body[1] == 0x8b {
            // gzip.NewReader reads the 10-byte header first.
            if body.len() < 10 && resp.body_err.is_none() {
                return Ok(Err("creating gzip reader: unexpected EOF".to_string()));
            }
            if body.len() >= 10 && body[2] != 8 {
                return Ok(Err("creating gzip reader: gzip: invalid header".to_string()));
            }
            if resp.body_err.is_some() {
                return Err(unsupported(
                    "a gzip result chunk cut short (flate's errors)",
                ));
            }
            crate::transport::gunzip(body).map_err(|e| {
                unsupported(format!("gzip result chunk (Go's gzip/flate texts): {e}"))
            })?
        } else {
            body.clone()
        };
        if arrow {
            let body_err = match &resp.body_err {
                None => None,
                Some(Error::Go(m)) => Some(m.as_str()),
                Some(u) => return Err(u.clone()),
            };
            return Ok(match self.arrow_rows(&data, rowtype, body_err)? {
                Ok(rows) => Ok(rows),
                Err(ArrowErr::Reader(m)) => Err(format!("creating ipc reader: {m}")),
                Err(ArrowErr::Decode(m)) => Err(format!("decoding arrow chunk: {m}")),
            });
        }
        json_chunk_rows(&data, resp.body_err.as_ref())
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
        if stream.fields.len() != rowtype.len() {
            return Err(unsupported(
                "Arrow schema width differs from the row type (gosnowflake panics)",
            ));
        }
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
        let mut rows = Vec::new();
        for batch in &stream.batches {
            let n = batch.first().map_or(0, crate::arrow::Column::len);
            let start = rows.len();
            rows.extend((0..n).map(|_| Vec::with_capacity(batch.len())));
            for (col, meta) in batch.iter().zip(&metas) {
                for r in 0..n {
                    match crate::convert::arrow_cell(meta, col, r, &session) {
                        Ok(cell) => rows[start + r].push(cell),
                        Err(Error::Go(m)) => return Ok(Err(ArrowErr::Decode(m))),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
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

/// `decodeChunk` for JSON: `[` + body + `]` decoded as `[][]*string` by `json.Decoder`
/// (Go's syntax and type error texts; a body read error, when the decoder needs bytes past
/// it, as `reading body: ...`), wrapped in `decoding json: `.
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
    let (start, end) = match gojsonc::decoder_first_value(&wrapped) {
        Ok(r) => r,
        Err(m) if m == gojsonc::UNSUPPORTED_SYNTAX => {
            return Err(unsupported(
                "a JSON syntax error text Go quotes with Unicode tables",
            ));
        }
        Err(m) if !complete && (m == "unexpected EOF" || m == "EOF") => {
            return match read_err {
                Some(Error::Go(e)) => Ok(Err(format!("decoding json: reading body: {e}"))),
                Some(u) => Err(u.clone()),
                None => Ok(Err(format!("decoding json: {m}"))),
            };
        }
        Err(m) => return Ok(Err(format!("decoding json: {m}"))),
    };
    if !complete
        || wrapped[end..]
            .iter()
            .any(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Err(unsupported(
            "data after a JSON result chunk's rows (a second Decode)",
        ));
    }
    let node = gojsonc::parse_valid(&wrapped[start..end]);
    let gojsonc::Kind::Array(rows) = node.kind else {
        return Err(unsupported("JSON result chunk is not an array"));
    };
    let kind = |n: &gojsonc::Node| n.value_name();
    let mut out = Vec::with_capacity(rows.len());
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
                out.push(row);
            }
            gojsonc::Kind::Null => {
                return Err(unsupported("a null row in a JSON result chunk"));
            }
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
    Ok(Ok(out))
}

/// `heartbeat.heartbeatMain`.
fn heartbeat_main(rest: &Rest) -> Result<()> {
    let mut params = Values::new();
    params.insert("requestId".to_string(), vec![new_uuid()]);
    params.insert("request_guid".to_string(), vec![new_uuid()]);
    let mut headers = get_headers();
    let t = rest.tokens();
    set_header(
        &mut headers,
        "Authorization",
        format!("Snowflake Token=\"{}\"", t.token),
    );
    let url = rest.full_url(HEARTBEAT_PATH, Some(&params));
    let resp = rest.post(
        url,
        &headers,
        Vec::new(),
        rest.request_timeout,
        RetryCfg::Nil,
    )?;
    let sid = Some(t.session_id);
    if resp.status == 200 {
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
            rest.renew_expired_session_token(rest.request_timeout, &t.token)?;
        }
        return Ok(());
    }
    rest.read_body_or_log(&resp, "heartbeat.go:121", sid)?;
    Err(SnowflakeError::with_state(
        crate::errors::ERR_FAILED_TO_HEARTBEAT,
        crate::errors::SQL_STATE_CONNECTION_FAILURE,
        "Failed to heartbeat.",
    )
    .into())
}
