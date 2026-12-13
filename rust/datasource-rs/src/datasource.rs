//! A port of tbls `datasource/` up to the point where it connects: `Analyze` dispatch,
//! `AnalyzeJSON`, `AnalyzeJSONStringOrFile`, the external-driver lookup of
//! `AnalyzeWithExtDriver`, the DSN preparation of the cloud and Azure SQL datasources,
//! and the `dsn.tls` rewriting of `ssl.go` for postgres and SQL Server.
//!
//! Database drivers are not implemented here: [`analyze`] returns what to open
//! ([`Analysis`]), and the loaded schema only for `json://`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;

use schema_rs::Schema;

use crate::dburl::{self, DbUrl, Parsed};
use crate::error::{Error, Result};
#[cfg(unix)]
use crate::gopath;
use crate::neturl::{self, Values, values_add, values_get, values_set};
use crate::redact;

/// `config.TLS`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tls {
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub verify: String,
}

impl Tls {
    fn is_empty(&self) -> bool {
        self.ca.is_empty() && self.cert.is_empty() && self.key.is_empty() && self.verify.is_empty()
    }
}

/// `config.DSN`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dsn {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub tls: Option<Tls>,
}

impl Dsn {
    /// A DSN with only a URL.
    pub fn new(url: impl Into<String>) -> Self {
        Dsn {
            url: url.into(),
            ..Default::default()
        }
    }
}

/// The tbls driver `datasource.Analyze` constructs (`drivers.Driver` selection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    /// `drivers/postgres` (postgres, pq, cockroachdb schemes).
    Postgres,
    /// `drivers/redshift` (`rs://`, `redshift://`).
    Redshift,
    /// `drivers/mysql` (mysql and the MySQL-protocol schemes except maria/mariadb).
    Mysql,
    /// `drivers/mariadb` (`maria://`, `mariadb://`).
    Mariadb,
    /// `drivers/sqlite`.
    Sqlite,
    /// `drivers/mssql` (sqlserver through dburl, and `azuresql://`).
    Mssql,
    /// `drivers/snowflake`.
    Snowflake,
    /// `drivers/clickhouse`.
    Clickhouse,
}

/// A database tbls opens through `dburl.Open(url)` (= `sql.Open(sql_driver, driver_dsn)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlTarget {
    pub kind: DriverKind,
    /// `s.Name` before the driver runs.
    pub schema_name: String,
    /// The URL string passed to `dburl.Open` (rewritten for TLS, mysql and sqlserver).
    pub url: String,
    /// The `database/sql` driver name (`u.Driver` of the re-parsed URL).
    pub sql_driver: String,
    /// The driver DSN (`u.DSN` of the re-parsed URL).
    pub driver_dsn: String,
    /// The re-parsed URL.
    pub dburl: DbUrl,
    /// `mysql.ShowAutoIcrrement()` was passed.
    pub show_auto_increment: bool,
    /// `mysql.HideAutoIcrrement()` was passed.
    pub hide_auto_increment: bool,
    /// Go panics with this message once the connection is open and pinged (`s.Name =
    /// splitted[2]` of a `snowflake://` DSN without a schema path, ADR-024): the caller opens
    /// and pings the database, then records the crash with
    /// `godiag::crash::panic(msg)` instead of analyzing.
    pub panic_after_ping: Option<String>,
}

/// What `datasource.Analyze` reads, up to the connection.
#[derive(Debug, Clone, PartialEq)]
pub enum Analysis {
    /// `json://`: the decoded and repaired schema.
    Schema(Box<Schema>),
    /// A database opened through dburl.
    Sql(Box<SqlTarget>),
    /// `azuresql://`: `sql.Open("azuresql", url)` with the mssql driver.
    AzureSql { url: String, schema_name: String },
    /// `mongodb://` / `mongo://`.
    Mongodb {
        uri: String,
        db_name: String,
        sample_size: i64,
        multiple_field_type: bool,
    },
    /// `dynamodb://` / `dynamo://`. `env` is what Go sets with `os.Setenv` first.
    Dynamodb {
        region: String,
        schema_name: String,
        env: Vec<(String, String)>,
    },
    /// `bq://` / `bigquery://`.
    Bigquery {
        project_id: String,
        dataset_id: String,
        schema_name: String,
        env: Vec<(String, String)>,
    },
    /// `span://` / `spanner://`.
    Spanner {
        project_id: String,
        instance_id: String,
        database_id: String,
        /// `projects/<p>/instances/<i>/databases/<d>`, also `s.Name`.
        db: String,
        env: Vec<(String, String)>,
    },
    /// `databricks://`.
    Databricks {
        workspace_url: String,
        dsn: String,
        catalog: String,
        schema: String,
        token: String,
        client_id: String,
        client_secret: String,
        schema_name: String,
    },
    /// `AnalyzeWithExtDriver`: run `bin` with `TBLS_DSN=<url>` appended to the
    /// environment, then decode its stdout with [`decode_ext_driver_output`].
    ExtDriver { bin: String, url: String },
    /// `AnalyzeHTTPResource` (`http://`, `https://` without `dsn.tls`): the caller runs it
    /// with its network stack (`datasource-http-rs`).
    HttpResource {
        url: String,
        headers: BTreeMap<String, String>,
    },
    /// `AnalyzeGitHubContent` (`github://` without `dsn.tls`): the caller runs it
    /// (`datasource-github-rs`).
    GitHubContent { url: String },
}

/// `supportDriversWithDburl`.
const SUPPORT_DRIVERS_WITH_DBURL: &[&str] = &[
    "postgres",
    "mysql",
    "sqlite3",
    "sqlserver",
    "azuresql",
    "snowflake",
    "clickhouse",
];

/// `tlsSupportedDrivers`.
const TLS_SUPPORTED_DRIVERS: &[&str] = &["mysql", "postgres", "sqlserver", "azuresql"];

/// Go `datasource.Analyze`, reading `PATH` from the environment for the external-driver
/// lookup.
pub fn analyze(dsn: &Dsn) -> Result<Analysis> {
    let path = path_env();
    analyze_with_path(dsn, &path)
}

/// `registerMySQLTLS` minus the `tls` parameter check: loads `dsn.tls` (`identity` is
/// `verify: identity` or an explicit `tls=true`), registers the `tls.Config` with the MySQL
/// driver and returns its name (`tbls-dsn-N`). Supplied by the MySQL driver crate.
pub type MysqlTlsRegister<'a> = &'a dyn Fn(&Tls, bool) -> Result<String>;

/// [`analyze`] with the MySQL `dsn.tls` registration (without one, MySQL with dsn.tls is an
/// internal error for library callers; the front door always passes it).
pub fn analyze_with_mysql_tls(dsn: &Dsn, register: MysqlTlsRegister<'_>) -> Result<Analysis> {
    let path = path_env();
    analyze_impl(dsn, &path, Some(register))
}

/// [`analyze`] with an explicit `PATH` value.
pub fn analyze_with_path(dsn: &Dsn, path_env: &str) -> Result<Analysis> {
    analyze_impl(dsn, path_env, None)
}

/// [`analyze_inner`] with credentials masked in its error texts (ADR-033): Go echoes the DSN
/// in `net/url`'s `parse "<url>": ...` errors; the port prints `***` for the userinfo
/// password and credential query values there.
fn analyze_impl(
    dsn: &Dsn,
    path_env: &str,
    mysql_tls: Option<MysqlTlsRegister<'_>>,
) -> Result<Analysis> {
    analyze_inner(dsn, path_env, mysql_tls).map_err(|e| match e {
        Error::Go(m) => Error::Go(redact::redact_message(&m)),
        e => e,
    })
}

fn analyze_inner(
    dsn: &Dsn,
    path_env: &str,
    mysql_tls: Option<MysqlTlsRegister<'_>>,
) -> Result<Analysis> {
    let mut urlstr = dsn.url.clone();
    if let Some(t) = &dsn.tls {
        if t.is_empty() {
            return Err(Error::go(
                "dsn.tls: at least one of ca, cert, key, verify must be set (check that env vars referenced under dsn.tls are set)",
            ));
        }
        let ok = match dburl::parse(&urlstr) {
            Ok(Parsed::Url(u)) => TLS_SUPPORTED_DRIVERS.contains(&u.driver.as_str()),
            Ok(Parsed::Foreign(_)) => false,
            Err(Error::Go(_)) => false,
            Err(e) => return Err(e),
        };
        if !ok {
            return Err(Error::go("dsn.tls is not supported for this datasource"));
        }
    }
    // With dsn.tls these schemes were refused above (not TLS-capable drivers).
    if urlstr.starts_with("https://") || urlstr.starts_with("http://") {
        return Ok(Analysis::HttpResource {
            url: urlstr,
            headers: dsn.headers.clone(),
        });
    }
    if urlstr.starts_with("github://") {
        return Ok(Analysis::GitHubContent { url: urlstr });
    }
    if urlstr.starts_with("json://") {
        return analyze_json(&urlstr).map(|s| Analysis::Schema(Box::new(s)));
    }
    if urlstr.starts_with("bq://") || urlstr.starts_with("bigquery://") {
        return prepare_bigquery(&urlstr);
    }
    if urlstr.starts_with("span://") || urlstr.starts_with("spanner://") {
        return prepare_spanner(&urlstr);
    }
    if urlstr.starts_with("dynamodb://") || urlstr.starts_with("dynamo://") {
        return prepare_dynamodb(&urlstr);
    }
    if urlstr.starts_with("mongodb://") || urlstr.starts_with("mongo://") {
        return prepare_mongodb(&urlstr);
    }
    if urlstr.starts_with("databricks://") {
        return prepare_databricks(&urlstr);
    }
    if urlstr.starts_with("azuresql://") {
        let (url, db) = prepare_azuresql_url(&dsn.url, dsn.tls.as_ref())?;
        return Ok(Analysis::AzureSql {
            url,
            schema_name: db,
        });
    }
    let mut u = match dburl::parse(&urlstr) {
        Ok(Parsed::Url(u)) if SUPPORT_DRIVERS_WITH_DBURL.contains(&u.driver.as_str()) => u,
        Ok(_) | Err(Error::Go(_)) => return analyze_with_ext_driver(&urlstr, path_env),
        Err(e) => return Err(e),
    };
    let short = u.short();
    let splitted: Vec<&str> = short.split('/').collect();
    if splitted.len() < 2 {
        return Err(invalid_dsn(&urlstr, &u)?);
    }
    if let Some(t) = &dsn.tls {
        apply_tls_config(&mut u, t, mysql_tls)?;
        urlstr = u.string();
    }
    let (mut show, mut hide) = (false, false);
    match u.driver.as_str() {
        "mysql" => {
            let mut values = u.url.query()?;
            if values.remove("show_auto_increment").is_some() {
                show = true;
            }
            if values.remove("hide_auto_increment").is_some() {
                hide = true;
            }
            u.url.raw_query = neturl::values_encode(&values);
            urlstr = u.string();
        }
        "sqlserver" | "azuresql" => {
            let mut values = u.url.query()?;
            let dbname = u
                .url
                .path
                .strip_prefix('/')
                .unwrap_or(&u.url.path)
                .to_string();
            values_add(&mut values, "database", &dbname);
            u.url.raw_query = neturl::values_encode(&values);
            urlstr = u.string();
        }
        _ => {}
    }
    // dburl.Open(urlstr): parse again, then sql.Open(u.Driver, u.DSN)
    // Re-parsing the URL string of a dburl-handled scheme keeps the scheme (`u.string()`
    // writes `u.url.scheme` back), so it is never `Foreign`; that arm keeps `u` itself.
    let opened = match dburl::parse(&urlstr)? {
        Parsed::Url(o) => o,
        Parsed::Foreign(_) => u.clone(),
    };
    let mut panic_after_ping = None;
    let (kind, schema_name) = match u.driver.as_str() {
        "postgres" => (
            if u.url.scheme == "rs" || u.url.scheme == "redshift" {
                DriverKind::Redshift
            } else {
                DriverKind::Postgres
            },
            splitted[1],
        ),
        "mysql" => (
            if u.url.scheme == "maria" || u.url.scheme == "mariadb" {
                DriverKind::Mariadb
            } else {
                DriverKind::Mysql
            },
            splitted[1],
        ),
        "sqlite3" => (DriverKind::Sqlite, splitted[splitted.len() - 1]),
        "sqlserver" | "azuresql" => (DriverKind::Mssql, splitted[1]),
        "snowflake" => match splitted.get(2) {
            Some(name) => (DriverKind::Snowflake, *name),
            None => {
                panic_after_ping = Some(format!(
                    "runtime error: index out of range [2] with length {}",
                    splitted.len()
                ));
                (DriverKind::Snowflake, "")
            }
        },
        "clickhouse" => (DriverKind::Clickhouse, splitted[1]),
        other => return Err(Error::go(format!("unsupported driver '{other}'"))),
    };
    Ok(Analysis::Sql(Box::new(SqlTarget {
        panic_after_ping,
        kind,
        schema_name: schema_name.to_string(),
        url: urlstr,
        sql_driver: opened.driver.clone(),
        driver_dsn: opened.dsn.clone(),
        dburl: *opened,
        show_auto_increment: show,
        hide_auto_increment: hide,
    })))
}

/// The Go message of an `*os.PathError` (`op path: errno text`, `gosys`'s table of the
/// running OS). The open, fstat and read system calls are Go's own, so every errno is
/// worded as Go words it; an error without an OS code (none is expected) keeps Rust's text.
fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    match gosys::oserror::path_error_any(op, path, e) {
        Ok(t) | Err(t) => Error::go(t),
    }
}

/// `os.Open(path)` followed by reading it all (what `json.Decoder` reads), with Go's error
/// messages.
fn read_go_file(path: &str) -> Result<Vec<u8>> {
    read_go_file_at(path, std::path::Path::new(path))
}

/// [`read_go_file`] of the OS path `os`, whose Go text in error messages is `path` (the
/// front door's escaped arguments, `config_rs::argbytes`).
pub fn read_go_file_at(path: &str, os: &std::path::Path) -> Result<Vec<u8>> {
    if path.contains('\0') {
        return Err(Error::go(format!("open {path}: invalid argument")));
    }
    let mut f = fs::File::open(os).map_err(|e| path_error("open", path, &e))?;
    let md = f.metadata().map_err(|e| path_error("stat", path, &e))?;
    if md.is_dir() {
        return Err(Error::go(format!("read {path}: is a directory")));
    }
    let mut buf = Vec::new();
    if md.is_file() {
        f.read_to_end(&mut buf)
            .map_err(|e| path_error("read", path, &e))?;
        return Ok(buf);
    }
    // A FIFO, character device or socket (`json://<(cmd)`, `/dev/stdin`): Go's json.Decoder
    // reads it incrementally and stops once the first value is complete, without waiting
    // for the writer to close.
    read_first_value_incrementally(&mut f, path, &mut buf)?;
    Ok(buf)
}

/// Reads `r` like `json.NewDecoder(r).Decode` does: until end of input, a read error, a
/// syntax error, or the end of the first JSON value (a number needs the byte after it).
fn read_first_value_incrementally(r: &mut dyn Read, path: &str, buf: &mut Vec<u8>) -> Result<()> {
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        let n = match r.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                // A read error before the value is complete is what Go's decoder returns
                // (`read <path>: <errno>`); after it, Go never sees it.
                return match gojson::decoder_first_value(buf) {
                    Ok(_) => Ok(()),
                    Err(m) if m == "EOF" || m == "unexpected EOF" => {
                        Err(path_error("read", path, &e))
                    }
                    Err(_) => Ok(()),
                };
            }
        };
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        match gojson::decoder_first_value(buf) {
            Ok((start, end)) => {
                let number = matches!(buf.get(start), Some(b'-' | b'0'..=b'9'));
                if end < buf.len() || !number {
                    return Ok(());
                }
            }
            Err(m) if m == "EOF" || m == "unexpected EOF" => {}
            // A syntax error: Go stops reading.
            Err(_) => return Ok(()),
        }
    }
}

/// Go `datasource.AnalyzeJSON` (`json://<path>`).
pub fn analyze_json(urlstr: &str) -> Result<Schema> {
    // strings.Split(urlstr, "json://")[1]
    let Some(path) = urlstr.split("json://").nth(1) else {
        // Go panics (ADR-024); Analyze only calls it for json:// URLs, so this is a guard.
        return Err(Error::Unsupported(godiag::crash::index_out_of_range(1, 1)));
    };
    let b = read_go_file(path)?;
    Ok(Schema::load_json(&b)?)
}

/// Go `datasource.AnalyzeJSONStringOrFile`.
pub fn analyze_json_string_or_file(str_or_path: &str) -> Result<Schema> {
    let b = if str_or_path.starts_with('{') {
        str_or_path.as_bytes().to_vec()
    } else {
        read_go_file(&gosys::filepath::clean(str_or_path))?
    };
    Ok(Schema::load_json(&b)?)
}

/// Go `datasource.AnalyzeJSONString` (deprecated alias).
pub fn analyze_json_string(s: &str) -> Result<Schema> {
    analyze_json_string_or_file(s)
}

/// Decode an external driver's stdout the way `AnalyzeWithExtDriver` does
/// (`json.Decoder.Decode` + `Repair`).
pub fn decode_ext_driver_output(stdout: &[u8]) -> Result<Schema> {
    Ok(Schema::load_json(stdout)?)
}

/// Go `exec.ExitError.Error()` for a failed external driver.
pub fn go_exit_status_message(status: std::process::ExitStatus) -> Result<String> {
    // (*os.ProcessState).String() of the running platform (gosys: Go's signal table). Every
    // state `std::process` returns (exited or signaled) has a text on the supported
    // platforms; anything else is worded from its exit code.
    Ok(gosys::process::process_state_text(&status)
        .unwrap_or_else(|| format!("exit status {}", status.code().unwrap_or(-1))))
}

/// `os.Getenv("PATH")`. On Unix a value that is not UTF-8 is kept losslessly in the escaped
/// form of [`crate::gobytes`] (the convention of `config_rs::argbytes`, collision-free), and
/// [`look_path`] turns candidates back into bytes.
fn path_env() -> String {
    std::env::var_os("PATH")
        .map(|v| escape_os(&v))
        .unwrap_or_default()
}

#[cfg(unix)]
fn escape_os(raw: &std::ffi::OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    crate::gobytes::escape(raw.as_bytes())
}

#[cfg(not(unix))]
fn escape_os(raw: &std::ffi::OsStr) -> String {
    // windows: Go's os.Getenv decodes UTF-16 with U+FFFD for unpaired surrogates.
    raw.to_string_lossy().into_owned()
}

/// The bytes an escaped [`path_env`] string stands for.
#[cfg(unix)]
fn unescape_os(s: &str) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(crate::gobytes::unescape(s))
}

/// os/exec `findExecutable` for a path that is not UTF-8: a regular file (not a directory)
/// with an execute bit.
#[cfg(unix)]
fn find_executable_os(p: &std::ffi::OsStr) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
}

/// What [`look_path`] found.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// A UTF-8 path.
    Path(String),
    /// A match whose path is not UTF-8 (escaped as in [`path_env`]; Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    Bytes(String),
}

/// `safeexec.LookPath(file)` (= `exec.LookPath` accepting `ErrDot`) over `path_env`
/// (Unix: `:`-separated, an empty entry is `.`).
#[cfg(unix)]
fn look_path(file: &str, path_env: &str) -> Option<Found> {
    if path_env.is_empty() {
        return None;
    }
    for dir in path_env.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let p = gopath::join(&[dir, file]);
        if crate::gobytes::has_escapes(&p) {
            if find_executable_os(&unescape_os(&p)) {
                return Some(Found::Bytes(p));
            }
            continue;
        }
        // os/exec findExecutable: stat, not a directory, faccessat(X_OK, AT_EACCESS).
        if goexec::find_executable(&p) {
            return Some(Found::Path(p));
        }
    }
    None
}

/// windows: `safeexec.LookPath` (`PATHEXT`, `;`-separated `PATH`; no current directory).
#[cfg(not(unix))]
fn look_path(file: &str, path_env: &str) -> Option<Found> {
    goexec::safeexec_look_path(file, path_env).map(Found::Path)
}

/// tbls' `invalid DSN: parse <urlstr> -> %#v` error with the credentials masked (ADR-033):
/// the URL through [`redact::redact_url`], and the `%#v` of the URL Go parses from that
/// masked string, so the `DSN:` field carries `***` in the driver's own syntax and every
/// other field is Go's. Were the masked string not to parse (masking only removes
/// characters `net/url` accepted), the original value is shown with its `DSN:` masked whole.
fn invalid_dsn(urlstr: &str, u: &DbUrl) -> Result<Error> {
    let masked = redact::redact_url(urlstr);
    let v = if masked == urlstr {
        u.go_syntax()?
    } else {
        match dburl::parse(&masked) {
            Ok(Parsed::Url(m)) => m.go_syntax()?,
            _ => {
                let mut c = u.clone();
                c.dsn = redact::MASK.to_string();
                c.url.raw_query = redact::redact_query(&c.url.raw_query);
                c.go_syntax()?
            }
        }
    };
    Ok(Error::go(format!("invalid DSN: parse {masked} -> {v}")))
}

/// Go `datasource.AnalyzeWithExtDriver`, up to running the command.
pub fn analyze_with_ext_driver(urlstr: &str, path_env: &str) -> Result<Analysis> {
    let u = neturl::parse(urlstr)?;
    let scheme = u.scheme;
    match look_path(&format!("tbls-driver-{scheme}"), path_env) {
        // exec.Command looks a bare name up again, and exec.LookPath (unlike safeexec)
        // refuses a match in the current directory (ErrDot), so Run fails
        // (`GODEBUG=execerrdot=0` is ignored, D6). windows: safeexec joins the PATH entry,
        // so the match always holds a separator.
        Some(Found::Path(bin)) if cfg!(unix) && !bin.contains('/') => Err(Error::go(format!(
            "exec: {}: cannot run executable found relative to current directory",
            crate::goquote::go_quote_go(&bin)?
        ))),
        Some(Found::Path(bin)) => Ok(Analysis::ExtDriver {
            bin,
            url: urlstr.to_string(),
        }),
        // A match in a PATH directory that is not UTF-8: `bin` holds Go's bytes as `gobytes`
        // escapes, and cmd-rs runs exactly those bytes (`goexec::run_spec`). A relative
        // match is ErrDot as above.
        Some(Found::Bytes(bin)) if !bin.contains('/') => Err(Error::go(format!(
            "exec: {}: cannot run executable found relative to current directory",
            crate::goquote::go_quote_go(&bin)?
        ))),
        Some(Found::Bytes(bin)) => Ok(Analysis::ExtDriver {
            bin,
            url: urlstr.to_string(),
        }),
        None => Err(Error::go(format!("unsupported driver '{scheme}'"))),
    }
}

/// `os.Setenv(key, value)` validity (`setenv: invalid argument`).
fn check_setenv(key: &str, value: &str) -> Result<()> {
    if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
        return Err(Error::go("setenv: invalid argument"));
    }
    Ok(())
}

/// `setEnvGoogleApplicationCredentials`.
fn google_credentials_env(values: &Values) -> Result<Vec<(String, String)>> {
    for k in ["google_application_credentials", "credentials", "creds"] {
        let v = values_get(values, k);
        if !v.is_empty() {
            check_setenv("GOOGLE_APPLICATION_CREDENTIALS", v)?;
            return Ok(vec![(
                "GOOGLE_APPLICATION_CREDENTIALS".to_string(),
                v.to_string(),
            )]);
        }
    }
    Ok(Vec::new())
}

fn prepare_bigquery(urlstr: &str) -> Result<Analysis> {
    let u = neturl::parse(urlstr)?;
    let splitted: Vec<&str> = u.path.split('/').collect();
    // `datasetID := splitted[1]` comes before the credentials are read: Go panics (ADR-024).
    let Some(dataset_id) = splitted.get(1) else {
        return Err(Error::Unsupported(godiag::crash::index_out_of_range(
            1,
            splitted.len(),
        )));
    };
    let project_id = u.host.clone();
    let env = google_credentials_env(&u.query()?)?;
    Ok(Analysis::Bigquery {
        schema_name: format!("{project_id}:{dataset_id}"),
        dataset_id: dataset_id.to_string(),
        project_id,
        env,
    })
}

fn prepare_spanner(urlstr: &str) -> Result<Analysis> {
    let u = neturl::parse(urlstr)?;
    let splitted: Vec<&str> = u.path.split('/').collect();
    // `splitted[1]`, `splitted[2]` before the credentials are read: Go panics (ADR-024).
    if splitted.len() < 3 {
        let i = if splitted.len() < 2 { 1 } else { 2 };
        return Err(Error::Unsupported(godiag::crash::index_out_of_range(
            i,
            splitted.len(),
        )));
    }
    let project_id = u.host.clone();
    let (instance_id, database_id) = (splitted[1].to_string(), splitted[2].to_string());
    let db = format!("projects/{project_id}/instances/{instance_id}/databases/{database_id}");
    let env = google_credentials_env(&u.query()?)?;
    Ok(Analysis::Spanner {
        project_id,
        instance_id,
        database_id,
        db,
        env,
    })
}

fn prepare_dynamodb(urlstr: &str) -> Result<Analysis> {
    let u = neturl::parse(urlstr)?;
    let values = u.query()?;
    // setEnvAWSCredentials: the first `aws_*` key met while ranging over the map is set (and
    // only that one). Go's order is random; the port takes the first in the URL, one of Go's
    // possible orders (D8, ADR-026).
    let first = neturl::query_key_order(&u.raw_query)
        .into_iter()
        .find(|k| k.starts_with("aws_") && values.contains_key(k))
        .or_else(|| values.keys().find(|k| k.starts_with("aws_")).cloned());
    let env = match first {
        None => Vec::new(),
        Some(k) => {
            let key = crate::gocase::to_upper(&k);
            let v = values_get(&values, &k);
            check_setenv(&key, v)?;
            vec![(key, v.to_string())]
        }
    };
    let region = u.host.clone();
    Ok(Analysis::Dynamodb {
        schema_name: format!("Amazon DynamoDB ({region})"),
        region,
        env,
    })
}

/// Go `strconv.ParseInt(s, 10, 64)`.
fn parse_int10(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Go `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn prepare_mongodb(urlstr: &str) -> Result<Analysis> {
    let u = neturl::parse(urlstr)?;
    let values = u.query()?;
    let parsed_path: Vec<&str> = u.path.split('/').collect();
    if parsed_path.len() != 2 {
        return Err(Error::go("no database name in the connection string"));
    }
    Ok(Analysis::Mongodb {
        uri: urlstr.to_string(),
        db_name: parsed_path[1].to_string(),
        sample_size: parse_int10(values_get(&values, "sampleSize")).unwrap_or(1000),
        multiple_field_type: parse_bool(values_get(&values, "multipleFieldType")).unwrap_or(false),
    })
}

fn validate_databricks_auth(token: &str, client_id: &str, client_secret: &str) -> Result<()> {
    let has_token = !token.is_empty();
    let has_oauth = !client_id.is_empty() && !client_secret.is_empty();
    if !has_token && !has_oauth {
        return Err(Error::go(
            "authentication required: provide either 'token' for PAT authentication or both 'client_id' and 'client_secret' for OAuth authentication",
        ));
    }
    if has_token && has_oauth {
        return Err(Error::go(
            "conflicting authentication methods: provide either 'token' for PAT authentication OR 'client_id'/'client_secret' for OAuth authentication, not both",
        ));
    }
    if client_id.is_empty() != client_secret.is_empty() {
        return Err(Error::go(
            "incomplete OAuth credentials: both 'client_id' and 'client_secret' are required for OAuth authentication",
        ));
    }
    Ok(())
}

fn prepare_databricks(urlstr: &str) -> Result<Analysis> {
    let u = neturl::parse(urlstr)?;
    let q = u.query()?;
    let catalog = values_get(&q, "catalog").to_string();
    if catalog.is_empty() {
        return Err(Error::go("no catalog name in the connection string"));
    }
    let schema = values_get(&q, "schema").to_string();
    let token = values_get(&q, "token").to_string();
    let client_id = values_get(&q, "client_id").to_string();
    let client_secret = values_get(&q, "client_secret").to_string();
    validate_databricks_auth(&token, &client_id, &client_secret)?;
    let schema_name = if schema.is_empty() {
        catalog.clone()
    } else {
        format!("{catalog}.{schema}")
    };
    let mut base = format!("catalog={catalog}");
    if !schema.is_empty() {
        base = format!("{base}&schema={schema}");
    }
    let (host, path) = (&u.host, &u.path);
    let dsn = if !token.is_empty() {
        format!("token:{token}@{host}{path}?{base}")
    } else {
        format!(
            "{host}{path}?authType=OauthM2M&clientID={client_id}&clientSecret={client_secret}&{base}"
        )
    };
    Ok(Analysis::Databricks {
        workspace_url: format!("https://{host}"),
        dsn,
        catalog,
        schema,
        token,
        client_id,
        client_secret,
        schema_name,
    })
}

/// `canonicalizeSQLServerKeys`: every key that is not lower case moves to its lower-case
/// form; a key whose lower-case form is already present is an error naming it. Go walks the
/// map's keys in random order, so with several colliding keys the key named differs between
/// runs. The port walks them in the order they first appear in the URL query (`raw_query`;
/// keys added since come after, sorted), one of Go's possible orders (D8, ADR-026).
fn canonicalize_sqlserver_keys(values: &mut Values, raw_query: &str) -> Result<()> {
    let mut keys = neturl::query_key_order(raw_query);
    keys.retain(|k| values.contains_key(k));
    for k in values.keys() {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    for k in keys {
        let lk = crate::gocase::to_lower(&k);
        if lk == k {
            continue;
        }
        if values.contains_key(&lk) {
            return Err(Error::go(format!(
                "connection string key {} provided more than once (keys are case-insensitive)",
                crate::goquote::go_quote_go(&k)?
            )));
        }
        if let Some(v) = values.remove(&k) {
            values.insert(lk, v);
        }
    }
    Ok(())
}

fn validate_tls_options(t: &Tls) -> Result<()> {
    if !t.verify.is_empty() && t.verify != "identity" {
        return Err(Error::go(format!(
            "invalid dsn.tls.verify value: {}",
            t.verify
        )));
    }
    if t.cert.is_empty() != t.key.is_empty() {
        return Err(Error::go(
            "dsn.tls.cert and dsn.tls.key must be set together",
        ));
    }
    Ok(())
}

fn apply_postgres_tls(t: &Tls, values: &mut Values) -> Result<()> {
    for p in [&t.ca, &t.cert, &t.key] {
        if p.contains(' ') {
            return Err(Error::go(format!(
                "certificate paths containing spaces are not supported for postgres DSNs: {p}"
            )));
        }
    }
    let mode = values_get(values, "sslmode").to_string();
    if matches!(mode.as_str(), "disable" | "allow" | "prefer") {
        return Err(Error::go(format!("dsn.tls conflicts with sslmode={mode}")));
    }
    if t.verify == "identity" {
        if !mode.is_empty() && mode != "verify-full" {
            return Err(Error::go(format!(
                "dsn.tls.verify: identity conflicts with sslmode={mode}"
            )));
        }
        values_set(values, "sslmode", "verify-full");
    } else if !t.ca.is_empty() && mode.is_empty() {
        values_set(values, "sslmode", "verify-ca");
    }
    if !t.ca.is_empty() {
        values_set(values, "sslrootcert", &t.ca);
    }
    if !t.cert.is_empty() {
        values_set(values, "sslcert", &t.cert);
        values_set(values, "sslkey", &t.key);
    }
    Ok(())
}

fn apply_sqlserver_tls(t: &Tls, values: &mut Values, raw_query: &str) -> Result<()> {
    canonicalize_sqlserver_keys(values, raw_query)?;
    if !t.cert.is_empty() {
        return Err(Error::go(
            "dsn.tls.cert/dsn.tls.key are not supported for driver 'sqlserver'",
        ));
    }
    let v = values_get(values, "trustservercertificate");
    if !v.is_empty() && parse_bool(v) == Some(true) {
        return Err(Error::go(
            "dsn.tls conflicts with trustservercertificate=true",
        ));
    }
    let enc = values_get(values, "encrypt").to_string();
    match crate::gocase::to_lower(&enc).as_str() {
        "" => values_set(values, "encrypt", "true"),
        "disable" | "optional" | "no" | "0" | "f" | "false" => {
            return Err(Error::go(format!("dsn.tls conflicts with encrypt={enc}")));
        }
        _ => {}
    }
    if !t.ca.is_empty() {
        values_set(values, "certificate", &t.ca);
        values_set(values, "trustservercertificate", "false");
    }
    Ok(())
}

/// `applyTLSConfig`. MySQL registers a `crypto/tls` config with the driver through
/// `mysql_tls` (an internal error without one; library callers only).
fn apply_tls_config(u: &mut DbUrl, t: &Tls, mysql_tls: Option<MysqlTlsRegister<'_>>) -> Result<()> {
    validate_tls_options(t)?;
    let mut values = u.url.query()?;
    match u.driver.as_str() {
        "mysql" => {
            let explicit = values_get(&values, "tls");
            if !matches!(explicit, "" | "skip-verify" | "true") {
                return Err(Error::go(format!(
                    "cannot combine tls={explicit} with dsn.tls"
                )));
            }
            // The tbls front door always passes the MySQL driver's registration
            // (`analyze_with_mysql_tls`, cmd-rs `source.rs`); only library callers of
            // `analyze` / `analyze_with_path` reach this internal error (never Go).
            let Some(register) = mysql_tls else {
                return Err(Error::go(
                    "internal error: dsn.tls for mysql needs analyze_with_mysql_tls",
                ));
            };
            let identity = t.verify == "identity" || explicit == "true";
            let name = register(t, identity)?;
            values_set(&mut values, "tls", &name);
        }
        "postgres" => apply_postgres_tls(t, &mut values)?,
        "sqlserver" | "azuresql" => apply_sqlserver_tls(t, &mut values, &u.url.raw_query)?,
        d => {
            return Err(Error::go(format!(
                "dsn.tls is not supported for driver '{d}'"
            )));
        }
    }
    u.url.raw_query = neturl::values_encode(&values);
    Ok(())
}

/// `prepareAzureSQLURL`: the `sqlserver://` URL to open with the `azuresql` driver and
/// the database name.
pub fn prepare_azuresql_url(urlstr: &str, t: Option<&Tls>) -> Result<(String, String)> {
    let mut u = neturl::parse(urlstr)?;
    let mut q = u.query()?;
    canonicalize_sqlserver_keys(&mut q, &u.raw_query)?;
    let mut db_name = values_get(&q, "database").to_string();
    if db_name.is_empty() && !u.path.is_empty() && u.path != "/" {
        db_name = u.path.strip_prefix('/').unwrap_or(&u.path).to_string();
        values_set(&mut q, "database", &db_name);
    }
    u.path.clear();
    if db_name.is_empty() {
        return Err(Error::go("no database name in azuresql connection string"));
    }
    if values_get(&q, "fedauth").is_empty() {
        if !u.username().is_empty() || !values_get(&q, "user id").is_empty() {
            values_set(&mut q, "fedauth", "ActiveDirectoryServicePrincipal");
        } else {
            values_set(&mut q, "fedauth", "ActiveDirectoryDefault");
        }
    }
    if let Some(t) = t {
        validate_tls_options(t)?;
        apply_sqlserver_tls(t, &mut q, "")?;
    }
    if values_get(&q, "encrypt").is_empty() {
        values_set(&mut q, "encrypt", "true");
    }
    u.raw_query = neturl::values_encode(&q);
    u.scheme = "sqlserver".to_string();
    Ok((u.string(), db_name))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// ADR-033: the invalid-DSN and `net/url` errors of `analyze` never print the password
    /// (assembled at run time); everything else is Go's text (Go's own output for the
    /// masked URL, see `tests/fixtures/dsn_adr033_expected.jsonl`).
    #[test]
    fn analyze_errors_mask_credentials() {
        let pw = format!("{}{}", "Sup3r", "Secr3t");
        let err = |url: String| match analyze_with_path(&Dsn::new(url), "") {
            Err(Error::Go(m)) => m,
            other => panic!("{other:?}"),
        };
        let addr = format!("(*url.Userinfo)({})", dburl::USERINFO_ADDR);
        let m = err(format!("pg://u:{pw}@h"));
        assert!(!m.contains(&pw), "{m}");
        assert_eq!(
            m,
            format!(
                "invalid DSN: parse pg://u:***@h -> &dburl.URL{{URL:url.URL{{Scheme:\"pg\", Opaque:\"\", User:{addr}, Host:\"h\", Path:\"\", Fragment:\"\", RawQuery:\"\", RawPath:\"\", RawFragment:\"\", ForceQuery:false, OmitHost:false}}, OriginalScheme:\"pg\", Transport:\"tcp\", SchemeName:\"postgres\", Driver:\"postgres\", Dialect:\"postgres\", DSN:\"host=h password=*** user=u\", hostPortDB:[]string{{\"h\", \"\", \"\"}}}}"
            )
        );
        let m = err(format!("my://u:{pw}@h/"));
        assert!(
            !m.contains(&pw) && m.contains(r#"DSN:"u:***@tcp(h)/""#),
            "{m}"
        );
        let m = err(format!("ms://h?database=d&password={pw}"));
        assert!(!m.contains(&pw), "{m}");
        assert!(
            m.starts_with("invalid DSN: parse ms://h?database=d&password=*** -> "),
            "{m}"
        );
        let m = err(format!("pg://u:{pw}@h:x/db"));
        assert_eq!(
            m,
            r#"parse "pg://u:***@h:x/db": invalid port ":x" after host"#
        );
        // Without credentials the texts are Go's, unchanged.
        assert!(err("pg://u@h".into()).starts_with("invalid DSN: parse pg://u@h -> "));
    }

    /// A reader that hands out `parts` one read at a time, then blocks forever (a FIFO whose
    /// writer keeps it open) — reading past the parts fails the test.
    struct Parts(Vec<std::io::Result<Vec<u8>>>);

    impl Read for Parts {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                panic!("read past the end: Go's decoder would have stopped");
            }
            match self.0.remove(0) {
                Ok(b) => {
                    out[..b.len()].copy_from_slice(&b);
                    Ok(b.len())
                }
                Err(e) => Err(e),
            }
        }
    }

    fn incremental(parts: Vec<std::io::Result<Vec<u8>>>) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        read_first_value_incrementally(&mut Parts(parts), "p", &mut buf).map(|()| buf)
    }

    /// F (formerly declined): a FIFO or device is read like json.Decoder reads it, stopping at
    /// the end of the first value without waiting for the writer to close.
    #[test]
    fn non_regular_files_are_read_up_to_the_first_value() {
        let b = incremental(vec![Ok(b"{\"name\":".to_vec()), Ok(b"\"a\"}".to_vec())]).unwrap();
        assert_eq!(Schema::load_json(&b).unwrap().name, "a");
        // A number needs the byte after it.
        let b = incremental(vec![Ok(b"12".to_vec()), Ok(b" ".to_vec())]).unwrap();
        assert_eq!(b, b"12 ");
        // A read error before the value is complete is Go's `read <path>: <errno>`.
        let e = incremental(vec![
            Ok(b"{".to_vec()),
            Err(std::io::Error::from_raw_os_error(5)),
        ])
        .unwrap_err();
        assert_eq!(e, Error::go("read p: input/output error"));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_json_source() {
        let dir = std::env::temp_dir().join(format!("ds-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("schema.json");
        let _ = std::fs::remove_file(&fifo);
        let ok = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return;
        }
        let p = fifo.clone();
        // The writer keeps the FIFO open after the value (Go returns without waiting).
        let w = std::thread::spawn(move || {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.write_all(br#"{"name":"fifo","tables":[]}"#).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
        let s = analyze_json(&format!("json://{}", fifo.display())).unwrap();
        assert_eq!(s.name, "fifo");
        w.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The external-driver lookup searches a PATH that is not UTF-8 (formerly declined).
    #[cfg(unix)]
    #[test]
    fn non_utf8_path_entries_are_searched() {
        use std::os::unix::ffi::OsStrExt;
        let raw = std::ffi::OsStr::from_bytes(b"/nonexistent/\xff:/also/missing");
        let esc = escape_os(raw);
        assert_eq!(unescape_os(&esc), raw);
        assert_eq!(look_path("tbls-driver-zz", &esc), None);
    }

    /// Formerly declined: percent-decoded bytes that are not UTF-8 reach the driver DSN as
    /// Go's bytes (`gobytes` escapes), SQLite file names included (drivers-sqlite-rs opens
    /// exactly those bytes).
    #[test]
    fn percent_decoded_bytes_in_driver_dsns() {
        let a = analyze(&Dsn::new("pg://h/db?application_name=a%FFb")).unwrap();
        let Analysis::Sql(t) = a else { panic!("{a:?}") };
        assert_eq!(
            crate::gobytes::unescape(&t.driver_dsn),
            b"application_name=a\xffb dbname=db host=h"
        );
        let a = analyze(&Dsn::new("my://u:p%E9@h/db?x=%FF")).unwrap();
        let Analysis::Sql(t) = a else { panic!("{a:?}") };
        assert_eq!(t.driver_dsn, "u:p\u{10FFE9}@tcp(h)/db?x=%FF");
        let a = analyze(&Dsn::new("sq:/tmp/x%FF.db")).unwrap();
        let Analysis::Sql(t) = a else { panic!("{a:?}") };
        assert_eq!(
            crate::gobytes::unescape(&t.driver_dsn),
            b"/tmp/x\xff.db?_loc=auto"
        );
    }

    /// Formerly declined: a `tbls-driver-*` found in a PATH directory whose name is not
    /// UTF-8 is handed to cmd-rs with Go's bytes (escapes); a relative one is ErrDot.
    #[cfg(unix)]
    #[test]
    fn ext_driver_in_a_non_utf8_directory() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("ds-extdrv-{}", std::process::id()));
        let dir = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
            &[base.as_os_str().as_bytes(), b"/d\xff"].concat(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("tbls-driver-zz");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = escape_os(dir.as_os_str());
        match analyze_with_ext_driver("zz://x", &path) {
            Ok(Analysis::ExtDriver { bin: b, url }) => {
                assert_eq!(crate::gobytes::unescape(&b), bin.as_os_str().as_bytes());
                assert_eq!(url, "zz://x");
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// D8-free Unicode case mapping of DSN keys (formerly declined): Go's simple mappings.
    #[test]
    fn dynamodb_non_ascii_key() {
        let a = prepare_dynamodb("dynamodb://r?aws_é=1").unwrap();
        match a {
            Analysis::Dynamodb { env, .. } => {
                assert_eq!(env, vec![("AWS_É".to_string(), "1".to_string())]);
            }
            other => panic!("{other:?}"),
        }
    }
}
