//! Port of tbls `drivers/bq/bq.go` and the BigQuery part of `datasource/gcp.go`
//! (`AnalyzeBigquery`, `NewBigqueryClient` after the URL handling datasource-rs did).

use std::sync::Arc;
use std::time::Duration;

use schema_rs::{Column, Dict, Driver, DriverMeta, Error, Label, Labels, Result, Schema, Table};

use crate::api::{self, Api, Sleeper};
use crate::gotypes;
use crate::model::{self, FieldSchema};

/// Test and embedding knobs. `Options::default()` is exactly what tbls does.
#[derive(Clone, Default)]
pub struct Options {
    /// The BigQuery base URL instead of Go's resolved default endpoint (tbls has no such
    /// option: for tests against a local server only).
    pub endpoint: Option<String>,
    /// The auth libraries' environment (HTTP, env, clock). Default: the real process
    /// (`GoHttpTransport`, process env with the DSN overlay, system clock).
    pub ctx: Option<gcpauth::Ctx>,
    /// Sleep between retries (default `std::thread::sleep`).
    pub sleeper: Option<Sleeper>,
    /// Stop with the last error after this many attempts of one call (tests only; Go
    /// retries until the context ends, tbls' never does).
    pub max_attempts: Option<usize>,
}

/// Go `bq.Bigquery` with its `*bigquery.Client`.
pub struct Bigquery {
    api: Api,
    project_id: String,
    dataset_id: String,
}

/// `datasource.AnalyzeBigquery` once datasource-rs has parsed the DSN
/// (`Analysis::Bigquery { project_id, dataset_id, schema_name, env }`).
pub fn analyze_bigquery(
    project_id: &str,
    dataset_id: &str,
    schema_name: &str,
    env: &[(String, String)],
) -> Result<Schema> {
    analyze_bigquery_with(project_id, dataset_id, schema_name, env, Options::default())
}

/// [`analyze_bigquery`] with [`Options`].
pub fn analyze_bigquery_with(
    project_id: &str,
    dataset_id: &str,
    schema_name: &str,
    env: &[(String, String)],
    opts: Options,
) -> Result<Schema> {
    let driver = Bigquery::new(project_id, dataset_id, env, opts)?;
    let mut s = Schema::new();
    s.name = schema_name.to_string();
    driver.analyze(&mut s)?;
    Ok(s)
}

/// The process context for the auth libraries (one per process: Go's `os.Setenv` of the
/// DSN's credentials persists).
pub fn process_ctx(env: &[(String, String)]) -> gcpauth::Ctx {
    gcpauth::Ctx {
        http: Arc::new(gcpauth::gohttp_transport::GoHttpTransport::new()),
        env: Arc::new(gcpauth::ProcessEnv {
            overlay: env.to_vec(),
        }),
        clock: Arc::new(gcpauth::SystemClock),
        process: process_state(),
    }
}

/// The process state of the auth libraries. Where `time.Local` comes from Go's embedded
/// tzdata (a `TZ` zone the system does not have) or an invalid `TZ` (Go: UTC), the log-line
/// time is formatted with `tbls_expr::gotime` (Go's `initLocal` with the `timetzdata` build
/// tag) instead of the system zone files.
fn process_state() -> Arc<gcpauth::ProcessState> {
    if gcpauth::internallog::local_zone_supported() {
        return gcpauth::ProcessState::global();
    }
    static STATE: std::sync::OnceLock<Arc<gcpauth::ProcessState>> = std::sync::OnceLock::new();
    STATE
        .get_or_init(|| {
            let mut p = gcpauth::ProcessState::new();
            p.log_time = Arc::new(local_rfc3339_now);
            Arc::new(p)
        })
        .clone()
}

/// `time.Now().Format(time.RFC3339)` in Go's `time.Local`.
pub fn local_rfc3339_now() -> String {
    use tbls_expr::gotime;
    let tz = std::env::var_os("TZ").map(|v| v.to_string_lossy().into_owned());
    let loc = Arc::new(gotime::local_for_tz(tz.as_deref()));
    let t = gotime::now().in_(loc);
    String::from_utf8_lossy(&t.format(b"2006-01-02T15:04:05Z07:00")).into_owned()
}

/// `bigquery.DetectProjectID`.
pub const DETECT_PROJECT_ID: &str = "*detect-project-id*";

/// `cloud.google.com/go/internal/detect.ProjectID(ctx, DetectProjectID, "", opts...)` with
/// tbls' options: `GOOGLE_CLOUD_PROJECT`, else the project of the credentials
/// `transport.Creds` returns for them: `GOOGLE_APPLICATION_CREDENTIALS_JSON`'s
/// `project_id` (`option.WithCredentials`), none for an impersonated token source
/// (`option.WithTokenSource`), else `google.FindDefaultCredentials` (the credentials file's
/// `project_id`, a client-secrets file has none, or the metadata server's project on GCE).
fn detect_project_id(ctx: &gcpauth::Ctx) -> Result<String> {
    let env_project = ctx.env.get("GOOGLE_CLOUD_PROJECT");
    if !env_project.is_empty() {
        return Ok(env_project);
    }
    let json_project = |json: &[u8]| -> String {
        // ConfigFromJSON first: a "web" / "installed" client-secrets file has no project.
        if let Ok(node) = gcpauth::gojson::parse(json)
            && let gcpauth::gojson::Kind::Object(m) = &node.kind
            && m.iter().any(|(k, v)| {
                (k.eq_ignore_ascii_case("web") || k.eq_ignore_ascii_case("installed"))
                    && matches!(v.kind, gcpauth::gojson::Kind::Object(_))
            })
        {
            return String::new();
        }
        gcpauth::gojson::unmarshal_struct(json, &gcpauth::structs::OAUTH2_CREDENTIALS_FILE)
            .map(|r| r.str("project_id"))
            .unwrap_or_default()
    };
    let project = if ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS").is_empty()
        && !ctx
            .env
            .get("GOOGLE_APPLICATION_CREDENTIALS_JSON")
            .is_empty()
    {
        json_project(
            ctx.env
                .get("GOOGLE_APPLICATION_CREDENTIALS_JSON")
                .as_bytes(),
        )
    } else if !ctx.env.get("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT").is_empty() {
        String::new()
    } else {
        let scopes = vec![gcpauth::BIGQUERY_SCOPE.to_string()];
        match gcpauth::oauth2lib::find_default_credentials(ctx, &scopes) {
            Ok(c) if !c.json.is_empty() => json_project(&c.json),
            // Metadata credentials: `metadata.ProjectID()` (an error leaves it empty).
            Ok(_) => gcpauth::metadata::project_id(ctx).unwrap_or_default(),
            Err(Error::Go(m)) => return Err(Error::Go(format!("fetching creds: {m}"))),
            Err(e) => return Err(e),
        }
    };
    if project.is_empty() {
        return Err(Error::Go(
            "unable to detect projectID, please refer to docs for DetectProjectID".into(),
        ));
    }
    Ok(project)
}

impl Bigquery {
    /// `NewBigqueryClient` (credentials, impersonation, `bigquery.NewClient`) and `bq.New`.
    pub fn new(
        project_id: &str,
        dataset_id: &str,
        env: &[(String, String)],
        opts: Options,
    ) -> Result<Bigquery> {
        let ctx = opts.ctx.clone().unwrap_or_else(|| process_ctx(env));
        // GOOGLE_SDK_GO_LOGGING_LEVEL: the client's and the auth library's internallog
        // loggers (BigQuery's reachable paths log at debug level only).
        let log = gcpauth::internallog::logger(&ctx);
        // A GOOGLE_CLOUD_UNIVERSE_DOMAIN that is not UTF-8 is read with its invalid bytes as
        // U+FFFD (Go keeps the bytes; the endpoint then fails to resolve in both, with that
        // host in the message).
        let universe = if ctx.env.non_utf8("GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
            std::env::var_os("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            ctx.env.get("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
        };
        let auth = gcpauth::client_auth(gcpauth::Service::Bigquery, &ctx)?;
        // Service.BasePath: the endpoint google.golang.org/api resolved (the default one, or
        // the mTLS endpoint with GOOGLE_API_USE_MTLS_ENDPOINT / a client certificate).
        let base = match &opts.endpoint {
            Some(e) => e.clone(),
            None if !auth.transport_plan().endpoint.is_empty() => {
                auth.transport_plan().endpoint.clone()
            }
            None => api::default_endpoint(&universe)?,
        };
        let client_cert = auth.transport_plan().client_cert.clone();
        let s2a = auth.transport_plan().s2a.clone();
        let env_for_s2a = auth.ctx().env.clone();
        // detect.ProjectID: only the sentinel triggers detection.
        let project_id = if project_id == DETECT_PROJECT_ID {
            detect_project_id(&ctx)?
        } else {
            project_id.to_string()
        };
        let sleeper = opts
            .sleeper
            .clone()
            .unwrap_or_else(|| Arc::new(|d: Duration| std::thread::sleep(d)));
        let mut api = Api::new(base, auth, sleeper, opts.max_attempts);
        api.log = log;
        if let Some(c) = client_cert {
            api.set_client_cert(&c);
        }
        if let Some(p) = s2a {
            api.set_s2a(p, env_for_s2a);
        }
        Ok(Bigquery {
            api,
            project_id,
            dataset_id: dataset_id.to_string(),
        })
    }

    /// Go `Analyze`.
    pub fn analyze(&self, s: &mut Schema) -> Result<()> {
        s.driver = Some(info());

        // ds.Metadata(ctx): bigquery.datasets.get
        let v = self.api.get(
            "projects/{+projectId}/datasets/{+datasetId}",
            &[
                ("projectId", &self.project_id),
                ("datasetId", &self.dataset_id),
            ],
            &[],
            gotypes::ROOT_DATASET,
        )?;
        let m = model::dataset_metadata(&v)?;
        s.desc = m.description;
        for (k, v) in m.labels {
            s.labels.0.push(Label {
                name: format!("{k}:{v}"),
                is_virtual: false,
            });
        }
        s.labels.0.sort_by(|a, b| a.name.cmp(&b.name));

        // ds.Tables(ctx): the iterator fetches a page when its buffer is empty.
        let mut tables = Vec::new();
        let mut token = String::new();
        let mut at_end = false;
        let mut buf: std::collections::VecDeque<Option<model::TableRef>> = Default::default();
        loop {
            while buf.is_empty() && !at_end {
                let v = self.api.get(
                    "projects/{+projectId}/datasets/{+datasetId}/tables",
                    &[
                        ("projectId", &self.project_id),
                        ("datasetId", &self.dataset_id),
                    ],
                    &[("pageToken", &token)],
                    gotypes::ROOT_TABLELIST,
                )?;
                let (refs, next) = model::table_list(&v)?;
                buf.extend(refs);
                token = next;
                if token.is_empty() {
                    at_end = true;
                }
            }
            let Some(r) = buf.pop_front() else {
                break;
            };
            let Some(r) = r else {
                // A table without tableReference: Go panics (nil pointer dereference, D7).
                return Err(Error::Unsupported(godiag::crash::nil_dereference()));
            };
            // t.Metadata(ctx): bigquery.tables.get
            let v = self.api.get(
                "projects/{+projectId}/datasets/{+datasetId}/tables/{+tableId}",
                &[
                    ("projectId", &r.project_id),
                    ("datasetId", &r.dataset_id),
                    ("tableId", &r.table_id),
                ],
                &[],
                gotypes::ROOT_TABLE,
            )?;
            let m = model::table_metadata(&v)?;
            let mut labels = Labels::default();
            for (k, v) in m.labels {
                labels.0.push(Label {
                    name: format!("{k}:{v}"),
                    is_virtual: false,
                });
            }
            labels.0.sort_by(|a, b| a.name.cmp(&b.name));
            let sep = format!("{}.", self.dataset_id);
            let name: String = m.full_id.split(sep.as_str()).skip(1).collect();
            let mut columns = Vec::new();
            list_columns(s, &m.schema, "", &mut columns);
            let t = s.alloc_table(Table {
                name,
                comment: m.description,
                r#type: m.r#type,
                def: m.view_query,
                columns,
                labels,
                ..Default::default()
            });
            tables.push(t);
        }
        s.tables = tables;

        // referenced tables of view
        let views: Vec<_> = s
            .tables
            .iter()
            .copied()
            .filter(|&t| s.table(t).r#type == "VIEW")
            .collect();
        for t in views {
            // ddl.ParseReferencedTables never fails (X); its error would be Go's text.
            let names = crate::ddl::parse_referenced_tables(s.table(t).def.clone())
                .map_err(|e| Error::Go(e.to_string()))?;
            for rts in names {
                let last = rts.rsplit('.').next().unwrap_or("").to_string();
                let rt = match s.find_table_by_name(&last) {
                    Ok(rt) => rt,
                    Err(_) => s.alloc_table(Table {
                        name: rts,
                        external: true,
                        ..Default::default()
                    }),
                };
                s.table_mut(t).referenced_tables.push(rt);
            }
        }
        Ok(())
    }

    /// Go `Info`.
    pub fn info(&self) -> Result<Driver> {
        Ok(info())
    }
}

/// Go `listColumns`.
fn list_columns(
    s: &mut Schema,
    fields: &[FieldSchema],
    prefix: &str,
    out: &mut Vec<schema_rs::ColumnId>,
) {
    for c in fields {
        let name = format!("{prefix}{}", c.name);
        out.push(s.alloc_column(Column {
            name: name.clone(),
            comment: c.description.clone(),
            nullable: !c.required,
            r#type: c.r#type.clone(),
            ..Default::default()
        }));
        if !c.schema.is_empty() {
            list_columns(s, &c.schema, &format!("{name}."), out);
        }
    }
}

/// Go `Info` (needs no client).
pub fn info() -> Driver {
    let mut dct = Dict::new();
    dct.merge([("Comment", "Description")]);
    Driver {
        name: "bigquery".to_string(),
        database_version: String::new(),
        meta: Some(DriverMeta {
            dict: Some(dct),
            ..DriverMeta::default()
        }),
    }
}
