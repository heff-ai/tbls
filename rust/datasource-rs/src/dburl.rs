//! A port of `github.com/xo/dburl` v0.58.0 as tbls configures it
//! (`internal/dburlscheme`): `Parse`, `URL.String`, `URL.Short`, the scheme table and the
//! DSN generators of the schemes tbls opens.
//!
//! Every scheme dburl registers is known (so an unknown scheme fails with dburl's own
//! error), but only the schemes whose driver tbls can open through dburl are processed in
//! full. Any other scheme is reported as [`Parsed::Foreign`]: whatever dburl would do
//! with it, tbls sends it to the external-driver path.

use crate::error::{Error, Result};
use crate::gopath::{self, FileKind};
use crate::goquote::go_quote_go as go_quote;
use crate::neturl::{self, Url, Values, values_get, values_set};

/// dburl transport bits.
const TRANSPORT_NONE: u8 = 0;
const TRANSPORT_TCP: u8 = 1;
const TRANSPORT_UDP: u8 = 2;
const TRANSPORT_UNIX: u8 = 4;
const TRANSPORT_ANY: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gen {
    Opaque,
    Pq,
    FromUrlPostgres(&'static str),
    Mysql,
    Sqlserver,
    Snowflake,
    Clickhouse,
}

#[derive(Debug, Clone, Copy)]
struct Handled {
    gen_: Gen,
    transport: u8,
    opaque: bool,
    defaults: &'static [(&'static str, &'static str)],
    dialect: &'static str,
}

struct SchemeDef {
    name: &'static str,
    /// `dburl.Protocols(name)`: the name and every alias.
    protocols: &'static [&'static str],
    /// `Aliases[0]`, the prefix of `Short()`.
    short: &'static str,
    handled: Option<Handled>,
}

const fn h(
    gen_: Gen,
    transport: u8,
    opaque: bool,
    defaults: &'static [(&'static str, &'static str)],
    dialect: &'static str,
) -> Option<Handled> {
    Some(Handled {
        gen_,
        transport,
        opaque,
        defaults,
        dialect,
    })
}

/// The scheme table after tbls' `internal/dburlscheme` init (from `dburl.Protocols` and
/// `dburl.ShortAlias`, recorded by the probe).
static SCHEMES: &[SchemeDef] = &[
    SchemeDef {
        name: "arangodb",
        protocols: &["arangodb", "ar", "arango"],
        short: "ar",
        handled: None,
    },
    SchemeDef {
        name: "athena",
        protocols: &["athena", "s3", "aws", "awsathena"],
        short: "s3",
        handled: None,
    },
    SchemeDef {
        name: "avatica",
        protocols: &["avatica", "av", "phoenix"],
        short: "av",
        handled: None,
    },
    SchemeDef {
        name: "bigquery",
        protocols: &["bigquery", "bq"],
        short: "bq",
        handled: None,
    },
    SchemeDef {
        name: "cassandra",
        protocols: &[
            "cassandra",
            "ca",
            "scy",
            "cql",
            "cass",
            "scylla",
            "datastax",
        ],
        short: "ca",
        handled: None,
    },
    SchemeDef {
        name: "chai",
        protocols: &["chai", "ci", "genji", "chaisql"],
        short: "ci",
        handled: None,
    },
    SchemeDef {
        name: "clickhouse",
        protocols: &["clickhouse", "ch"],
        short: "ch",
        handled: h(Gen::Clickhouse, TRANSPORT_ANY, false, &[], "clickhouse"),
    },
    SchemeDef {
        name: "cockroachdb",
        protocols: &["cockroachdb", "cr", "cdb", "crdb", "cockroach"],
        short: "cr",
        handled: h(
            Gen::FromUrlPostgres("postgres://localhost:26257/?sslmode=disable"),
            TRANSPORT_NONE,
            false,
            &[],
            "cockroachdb",
        ),
    },
    SchemeDef {
        name: "cosmos",
        protocols: &["cosmos", "cm"],
        short: "cm",
        handled: None,
    },
    SchemeDef {
        name: "couchbase",
        protocols: &["couchbase", "n1", "n1ql"],
        short: "n1",
        handled: None,
    },
    SchemeDef {
        name: "cratedb",
        protocols: &["cratedb", "ct", "crate"],
        short: "ct",
        handled: None,
    },
    SchemeDef {
        name: "csvq",
        protocols: &["csvq", "cs", "tsv", "csv", "json"],
        short: "cs",
        handled: None,
    },
    SchemeDef {
        name: "databend",
        protocols: &["databend", "dd", "bend"],
        short: "dd",
        handled: None,
    },
    SchemeDef {
        name: "databricks",
        protocols: &["databricks", "br", "brick", "bricks", "databrick"],
        short: "br",
        handled: None,
    },
    SchemeDef {
        name: "drill",
        protocols: &["drill", "dl"],
        short: "dl",
        handled: None,
    },
    SchemeDef {
        name: "druid",
        protocols: &["druid", "dr"],
        short: "dr",
        handled: None,
    },
    SchemeDef {
        name: "duckdb",
        protocols: &["duckdb", "dk", "ddb", "duck"],
        short: "dk",
        handled: None,
    },
    SchemeDef {
        name: "dynamodb",
        protocols: &["dynamodb", "dy", "dyn", "dynamo"],
        short: "dy",
        handled: None,
    },
    SchemeDef {
        name: "elasticsearch",
        protocols: &["elasticsearch", "es", "elastic"],
        short: "es",
        handled: None,
    },
    SchemeDef {
        name: "exasol",
        protocols: &["exasol", "ex", "exa"],
        short: "ex",
        handled: None,
    },
    SchemeDef {
        name: "file",
        protocols: &["file", "fi"],
        short: "fi",
        handled: h(Gen::Opaque, TRANSPORT_NONE, true, &[], ""),
    },
    SchemeDef {
        name: "firebirdsql",
        protocols: &["firebirdsql", "fb", "firebird"],
        short: "fb",
        handled: None,
    },
    SchemeDef {
        name: "flightsql",
        protocols: &["flightsql", "fl", "flight"],
        short: "fl",
        handled: None,
    },
    SchemeDef {
        name: "hdb",
        protocols: &["hdb", "sa", "sap", "hana", "saphana"],
        short: "sa",
        handled: None,
    },
    SchemeDef {
        name: "hive",
        protocols: &["hive", "hi", "hive2"],
        short: "hi",
        handled: None,
    },
    SchemeDef {
        name: "impala",
        protocols: &["impala", "im"],
        short: "im",
        handled: None,
    },
    SchemeDef {
        name: "influxdb",
        protocols: &["influxdb", "in", "influx"],
        short: "in",
        handled: None,
    },
    SchemeDef {
        name: "influxql",
        protocols: &["influxql", "iq"],
        short: "iq",
        handled: None,
    },
    SchemeDef {
        name: "k8s",
        protocols: &["k8s", "k", "k8", "kc", "kube", "kubernetes"],
        short: "k",
        handled: None,
    },
    SchemeDef {
        name: "libsql",
        protocols: &["libsql", "ls", "turso"],
        short: "ls",
        handled: None,
    },
    SchemeDef {
        name: "maxcompute",
        protocols: &["maxcompute", "mc"],
        short: "mc",
        handled: None,
    },
    SchemeDef {
        name: "memsql",
        protocols: &["memsql", "me"],
        short: "me",
        handled: h(Gen::Mysql, TRANSPORT_NONE, false, &[], "memsql"),
    },
    SchemeDef {
        name: "moderncsqlite",
        protocols: &["moderncsqlite", "mq", "modernsqlite"],
        short: "mq",
        handled: None,
    },
    SchemeDef {
        name: "mysql",
        protocols: &["mysql", "my", "maria", "aurora", "mariadb", "percona"],
        short: "my",
        handled: h(
            Gen::Mysql,
            TRANSPORT_TCP | TRANSPORT_UDP | TRANSPORT_UNIX,
            false,
            &[],
            "mysql",
        ),
    },
    SchemeDef {
        name: "neo4j",
        protocols: &["neo4j", "nj", "n4j", "neo"],
        short: "nj",
        handled: None,
    },
    SchemeDef {
        name: "odbc",
        protocols: &["odbc", "od"],
        short: "od",
        handled: None,
    },
    SchemeDef {
        name: "opensearch",
        protocols: &["opensearch", "os", "open"],
        short: "os",
        handled: None,
    },
    SchemeDef {
        name: "oracle",
        protocols: &["oracle", "or", "oci", "ora", "odpi", "oci8", "odpi-c"],
        short: "or",
        handled: None,
    },
    SchemeDef {
        name: "pgx",
        protocols: &["pgx", "px"],
        short: "px",
        handled: None,
    },
    SchemeDef {
        name: "pinot",
        protocols: &["pinot", "pi"],
        short: "pi",
        handled: None,
    },
    SchemeDef {
        name: "postgres",
        protocols: &["postgres", "pg", "pgsql", "postgresql"],
        short: "pg",
        handled: h(Gen::Pq, TRANSPORT_UNIX, false, &[], "postgres"),
    },
    SchemeDef {
        name: "pq",
        protocols: &["pq", "pq", "libpq"],
        short: "pq",
        handled: h(Gen::Pq, TRANSPORT_UNIX, false, &[], "postgres"),
    },
    SchemeDef {
        name: "presto",
        protocols: &["presto", "pr", "prestodb"],
        short: "pr",
        handled: None,
    },
    SchemeDef {
        name: "questdb",
        protocols: &["questdb", "qs"],
        short: "qs",
        handled: None,
    },
    SchemeDef {
        name: "redshift",
        protocols: &["redshift", "rs"],
        short: "rs",
        handled: h(
            Gen::FromUrlPostgres("postgres://localhost:5439/"),
            TRANSPORT_NONE,
            false,
            &[],
            "redshift",
        ),
    },
    SchemeDef {
        name: "rqlite",
        protocols: &["rqlite", "rq"],
        short: "rq",
        handled: None,
    },
    SchemeDef {
        name: "snowflake",
        protocols: &["snowflake", "sf"],
        short: "sf",
        handled: h(Gen::Snowflake, TRANSPORT_NONE, false, &[], "snowflake"),
    },
    SchemeDef {
        name: "solr",
        protocols: &["solr", "so"],
        short: "so",
        handled: None,
    },
    SchemeDef {
        name: "spanner",
        protocols: &["spanner", "sp"],
        short: "sp",
        handled: None,
    },
    SchemeDef {
        name: "sqlite3",
        protocols: &["sqlite3", "sq", "sqlite"],
        short: "sq",
        handled: h(
            Gen::Opaque,
            TRANSPORT_NONE,
            true,
            &[("_loc", "auto")],
            "sqlite3",
        ),
    },
    SchemeDef {
        name: "sqlserver",
        protocols: &["sqlserver", "ms", "mssql", "azuresql"],
        short: "ms",
        handled: h(Gen::Sqlserver, TRANSPORT_NONE, false, &[], "sqlserver"),
    },
    SchemeDef {
        name: "surrealdb",
        protocols: &["surrealdb", "sr", "sur", "surreal"],
        short: "sr",
        handled: None,
    },
    SchemeDef {
        name: "tablestore",
        protocols: &["tablestore", "ot", "ots"],
        short: "ot",
        handled: None,
    },
    SchemeDef {
        name: "tidb",
        protocols: &["tidb", "ti"],
        short: "ti",
        handled: h(Gen::Mysql, TRANSPORT_NONE, false, &[], "tidb"),
    },
    SchemeDef {
        name: "trino",
        protocols: &["trino", "tr"],
        short: "tr",
        handled: None,
    },
    SchemeDef {
        name: "vertica",
        protocols: &["vertica", "ve"],
        short: "ve",
        handled: None,
    },
    SchemeDef {
        name: "vitess",
        protocols: &["vitess", "vt"],
        short: "vt",
        handled: h(Gen::Mysql, TRANSPORT_NONE, false, &[], "vitess"),
    },
    SchemeDef {
        name: "voltdb",
        protocols: &["voltdb", "vo", "vdb", "volt"],
        short: "vo",
        handled: None,
    },
    SchemeDef {
        name: "ydb",
        protocols: &["ydb", "yd"],
        short: "yd",
        handled: None,
    },
];

fn lookup(scheme: &str) -> Option<&'static SchemeDef> {
    SCHEMES.iter().find(|s| s.protocols.contains(&scheme))
}

/// Go `dburl.Protocols(name)`: the scheme name followed by its aliases.
pub fn protocols(name: &str) -> Option<&'static [&'static str]> {
    lookup(name).map(|s| s.protocols)
}

/// Go `dburl.ShortAlias(name)`.
pub fn short_alias(name: &str) -> &'static str {
    lookup(name).map(|s| s.short).unwrap_or("")
}

/// Every registered scheme name, sorted.
pub fn scheme_names() -> Vec<&'static str> {
    SCHEMES.iter().map(|s| s.name).collect()
}

/// The dburl scheme name registered for `scheme` (a name or alias), if any.
pub fn scheme_name(scheme: &str) -> Option<&'static str> {
    lookup(scheme).map(|s| s.name)
}

/// Go `dburl.URL`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbUrl {
    pub url: Url,
    pub original_scheme: String,
    pub transport: String,
    pub scheme_name: String,
    pub driver: String,
    pub dialect: String,
    pub dsn: String,
    /// The unexported `hostPortDB` (set by the postgres and mysql generators).
    pub host_port_db: Option<Vec<String>>,
}

/// The outcome of [`parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// A URL of a scheme tbls opens through dburl.
    Url(Box<DbUrl>),
    /// A scheme dburl knows but whose driver tbls does not open through dburl (the
    /// scheme's name). dburl would parse it or fail; tbls sends it to the external-driver
    /// path either way.
    Foreign(String),
}

/// Go `dburl.Parse`. `Err(Error::Go)` carries dburl's (or net/url's) message.
pub fn parse(urlstr: &str) -> Result<Parsed> {
    parse_depth(urlstr, 0)
}

fn parse_depth(urlstr: &str, depth: u32) -> Result<Parsed> {
    // Parse recurses for scheme-less, `file:` and opaque URLs; every chain ends within three
    // steps (scheme-less -> typ:, file: -> typ://, opaque -> scheme://; `SchemeType` never
    // answers `file`), so this guard is unreachable. Were it reached, Go would recurse to
    // its goroutine stack limit (`fatal error: stack overflow`, exit 2; D7).
    if depth > 64 {
        return Err(Error::Unsupported(godiag::crash::stack_overflow()));
    }
    let v = neturl::parse(urlstr)?;
    if v.scheme.is_empty() {
        if let Ok(typ) = scheme_type(urlstr) {
            return parse_depth(&format!("{typ}:{urlstr}"), depth + 1);
        }
        return Err(Error::go("invalid database scheme"));
    }
    let slen = v.scheme.len();
    let mut u = DbUrl {
        original_scheme: urlstr[..slen].to_string(),
        transport: "tcp".to_string(),
        url: v,
        ..Default::default()
    };
    let mut check_transport = false;
    if let Some(i) = u.url.scheme.find('+') {
        u.transport = urlstr[i + 1..slen].to_string();
        u.url.scheme.truncate(i);
        check_transport = true;
    }
    let Some(scheme) = lookup(&u.url.scheme) else {
        return Err(Error::go("unknown database scheme"));
    };
    let Some(hd) = scheme.handled else {
        return Ok(Parsed::Foreign(scheme.name.to_string()));
    };
    if scheme.name == "file" {
        let s = u.opaque_or_path().to_string();
        if u.transport != "tcp" || u.original_scheme.contains('+') {
            return Err(Error::go("invalid transport protocol"));
        }
        if s.is_empty() {
            return Err(Error::go("missing path"));
        }
        let typ = scheme_type(&s)?;
        return parse_depth(&format!("{typ}://{}", u.build_opaque()), depth + 1);
    } else if !hd.opaque && !u.url.opaque.is_empty() {
        return parse_depth(
            &format!("{}://{}", u.original_scheme, u.build_opaque()),
            depth + 1,
        );
    } else if hd.opaque && u.url.opaque.is_empty() {
        u.url.opaque = format!("{}{}", u.url.host, u.url.path);
        u.url.host.clear();
        u.url.path.clear();
        u.url.raw_path.clear();
    } else if !check_transport
        && (u.url.host == "."
            || (u.url.host.is_empty() && !u.url.path.trim_start_matches_once('/').is_empty()))
    {
        u.transport = "unix".to_string();
    }
    u.check_transport(hd.transport, check_transport)?;
    u.scheme_name = scheme.name.to_string();
    u.dialect = hd.dialect.to_string();
    let raw_query = u.url.raw_query.clone();
    u.url.raw_query = with_defaults(&raw_query, hd.defaults)?;
    let generated = generate(hd.gen_, &mut u);
    u.url.raw_query = raw_query;
    let (dsn, driver) = generated?;
    u.dsn = dsn;
    u.driver = if driver.is_empty() {
        scheme.name.to_string()
    } else {
        driver
    };
    Ok(Parsed::Url(Box::new(u)))
}

trait TrimOnce {
    fn trim_start_matches_once(&self, p: char) -> &str;
}

impl TrimOnce for String {
    fn trim_start_matches_once(&self, p: char) -> &str {
        self.strip_prefix(p).unwrap_or(self)
    }
}

/// Go `strings.TrimPrefix(s, "/")`.
fn trim_slash(s: &str) -> &str {
    s.strip_prefix('/').unwrap_or(s)
}

fn with_defaults(raw_query: &str, defaults: &[(&str, &str)]) -> Result<String> {
    if defaults.is_empty() {
        return Ok(raw_query.to_string());
    }
    let (q, _) = neturl::parse_query(raw_query)?;
    let mut keys: Vec<&str> = defaults
        .iter()
        .filter(|(k, _)| values_get(&q, k).is_empty())
        .map(|(k, _)| *k)
        .collect();
    if keys.is_empty() {
        return Ok(raw_query.to_string());
    }
    keys.sort_unstable();
    let default_of = |name: &str| {
        defaults
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .unwrap_or("")
    };
    let mut parts: Vec<String> = Vec::new();
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        if let Ok(name) = neturl::query_unescape_go(k)
            && v.is_empty()
            && !default_of(&name).is_empty()
        {
            continue;
        }
        parts.push(part.to_string());
    }
    for k in keys {
        parts.push(format!(
            "{}={}",
            neturl::query_escape(k),
            neturl::query_escape(default_of(k))
        ));
    }
    Ok(parts.join("&"))
}

fn generate(g: Gen, u: &mut DbUrl) -> Result<(String, String)> {
    match g {
        Gen::Opaque => {
            if u.url.opaque.is_empty() {
                return Err(Error::go("missing path"));
            }
            Ok((
                format!("{}{}", u.url.opaque, gen_query_options(&u.url.query()?)),
                String::new(),
            ))
        }
        Gen::Pq => gen_postgres(u).map(|d| (d, "postgres".to_string())),
        Gen::FromUrlPostgres(def) => gen_from_url(def, u).map(|d| (d, "postgres".to_string())),
        Gen::Mysql => gen_mysql(u, ""),
        Gen::Sqlserver => gen_sqlserver(u),
        Gen::Snowflake => gen_snowflake(u),
        Gen::Clickhouse => match u.transport.to_lowercase().as_str() {
            "" | "tcp" => {
                gen_from_url("clickhouse://localhost:9000/", u).map(|d| (d, String::new()))
            }
            "http" => gen_from_url("http://localhost/", u).map(|d| (d, String::new())),
            "https" => gen_from_url("https://localhost/", u).map(|d| (d, String::new())),
            _ => Err(Error::go("invalid transport protocol")),
        },
    }
}

fn gen_query_options(q: &Values) -> String {
    let s = neturl::values_encode(q);
    if s.is_empty() { s } else { format!("?{s}") }
}

/// Go `dburl.GenFromURL(defaults)`.
fn gen_from_url(defaults: &str, u: &DbUrl) -> Result<String> {
    let z = neturl::parse(defaults)?;
    let opaque = if u.url.opaque.is_empty() {
        z.opaque.clone()
    } else {
        u.url.opaque.clone()
    };
    let user = if u.url.user.is_some() {
        u.url.user.clone()
    } else {
        z.user.clone()
    };
    let mut host = z.hostname().to_string();
    let mut port = z.port().to_string();
    if !u.url.hostname().is_empty() {
        host = u.url.hostname().to_string();
    }
    if !u.url.port().is_empty() {
        port = u.url.port().to_string();
    }
    if !port.is_empty() {
        host = format!("{host}:{port}");
    }
    let path = if u.url.path.is_empty() {
        z.path.clone()
    } else {
        u.url.path.clone()
    };
    let raw_path = if u.url.raw_path.is_empty() {
        z.raw_path.clone()
    } else {
        u.url.raw_path.clone()
    };
    let mut q = z.query()?;
    for (k, v) in u.url.query()? {
        values_set(&mut q, &k, &v.join(" "));
    }
    let fragment = if u.url.fragment.is_empty() {
        z.fragment.clone()
    } else {
        u.url.fragment.clone()
    };
    let y = Url {
        scheme: z.scheme.clone(),
        opaque,
        user,
        host,
        path,
        raw_path,
        raw_query: neturl::values_encode(&q),
        fragment,
        ..Default::default()
    };
    let s = y.string();
    Ok(s.strip_prefix("truncate://")
        .map(str::to_string)
        .unwrap_or(s))
}

fn quote_postgres(s: &str) -> String {
    if !s.contains(['\'', '\\']) && !s.chars().any(char::is_whitespace) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// Go `dburl.GenPostgres` (via `GenPq`).
fn gen_postgres(u: &mut DbUrl) -> Result<String> {
    let mut host = u.url.hostname().to_string();
    let mut port = u.url.port().to_string();
    let mut dbname = trim_slash(&u.url.path).to_string();
    if host == "." {
        return Err(Error::go("relative path not supported"));
    }
    if u.transport == "unix" {
        if host.is_empty() {
            dbname = format!("/{dbname}");
        }
        (host, port, dbname) = resolve_dir(&gopath::join(&[&host, &dbname]));
    }
    let mut q = u.url.query()?;
    values_set(&mut q, "host", &host);
    values_set(&mut q, "port", &port);
    values_set(&mut q, "dbname", &dbname);
    if let Some(ui) = &u.url.user {
        values_set(&mut q, "user", &ui.username);
        values_set(&mut q, "password", &ui.password);
    }
    if u.host_port_db.is_none() {
        u.host_port_db = Some(vec![host, port, dbname]);
    }
    let mut opts = Vec::new();
    for (k, v) in neturl::values_sorted(&q) {
        let val = quote_postgres(&v.join(","));
        if !val.is_empty() {
            opts.push(format!("{k}={val}"));
        }
    }
    Ok(opts.join(" "))
}

/// Go `dburl.genMysql(u, defaultPort)`.
fn gen_mysql(u: &mut DbUrl, default_port: &str) -> Result<(String, String)> {
    let mut host = u.url.hostname().to_string();
    let mut port = u.url.port().to_string();
    let mut dbname = trim_slash(&u.url.path).to_string();
    let mut dsn = String::new();
    if let Some(ui) = &u.url.user
        && !ui.username.is_empty()
    {
        let mut n = ui.username.clone();
        if ui.password_set {
            n.push(':');
            n.push_str(&ui.password);
        }
        dsn.push_str(&n);
        dsn.push('@');
    }
    if u.transport == "unix" {
        if host.is_empty() {
            dbname = format!("/{dbname}");
        }
        (host, dbname) = resolve_socket(&gopath::join(&[&host, &dbname]));
        port.clear();
    }
    if u.host_port_db.is_none() {
        u.host_port_db = Some(vec![host.clone(), port.clone(), dbname.clone()]);
    }
    if u.transport != "unix" {
        if host.is_empty() {
            host = "localhost".to_string();
        }
        if port.is_empty() {
            port = default_port.to_string();
        }
    }
    if !port.is_empty() {
        port = format!(":{port}");
    }
    dsn.push_str(&format!("{}({host}{port})/{dbname}", u.transport));
    Ok((
        format!("{dsn}{}", gen_query_options(&u.url.query()?)),
        "mysql".to_string(),
    ))
}

/// tbls' `genSqlserver` (internal/dburlscheme).
fn gen_sqlserver(u: &DbUrl) -> Result<(String, String)> {
    let mut z = Url {
        scheme: "sqlserver".to_string(),
        opaque: u.url.opaque.clone(),
        user: u.url.user.clone(),
        host: u.url.host.clone(),
        path: u.url.path.clone(),
        raw_query: u.url.raw_query.clone(),
        fragment: u.url.fragment.clone(),
        ..Default::default()
    };
    if z.host.is_empty() {
        z.host = "localhost".to_string();
    }
    let mut driver = "sqlserver";
    if u.url.scheme.to_lowercase().contains("azuresql")
        || !values_get(&u.url.query()?, "fedauth").is_empty()
    {
        driver = "azuresql";
    }
    let v: Vec<String> = trim_slash(&z.path).split('/').map(str::to_string).collect();
    let mut q = z.query()?;
    let n = v.len();
    if !q.contains_key("database") && n != 0 && !v[0].is_empty() {
        values_set(&mut q, "database", &v[n - 1]);
        z.path = format!("/{}", v[..n - 1].join("/"));
        z.raw_query = neturl::values_encode(&q);
    }
    Ok((z.string(), driver.to_string()))
}

/// tbls' `genSnowflake` (internal/dburlscheme).
fn gen_snowflake(u: &DbUrl) -> Result<(String, String)> {
    let host = u.url.hostname();
    let mut port = u.url.port().to_string();
    let dbname = trim_slash(&u.url.path);
    if host.is_empty() {
        return Err(Error::go("missing host"));
    }
    if !port.is_empty() {
        port = format!(":{port}");
    }
    let Some(ui) = &u.url.user else {
        return Err(Error::go("missing user"));
    };
    let mut user = ui.username.clone();
    if !ui.password.is_empty() {
        user.push(':');
        user.push_str(&ui.password);
    }
    let mut dsn = format!("{user}@{host}{port}/{dbname}");
    let q = neturl::values_encode(&u.url.query()?);
    if !q.is_empty() {
        dsn.push('?');
        dsn.push_str(&q);
    }
    Ok((dsn, String::new()))
}

fn mode(s: &str) -> Option<FileKind> {
    gopath::dburl_stat(s)
}

/// Go `dburl.resolveSocket`.
fn resolve_socket(s: &str) -> (String, String) {
    let mut dir = s.to_string();
    let mut dbname = String::new();
    while !dir.is_empty() && dir != "/" && dir != "." {
        if mode(&dir) == Some(FileKind::Socket) {
            return (dir, dbname);
        }
        let d = gopath::dir(&dir);
        dbname = gopath::base(&dir);
        dir = d;
    }
    (s.to_string(), String::new())
}

/// Go `dburl.resolveDir`.
fn resolve_dir(s: &str) -> (String, String, String) {
    let mut dir = s.to_string();
    while !dir.is_empty() && dir != "/" && dir != "." {
        let mut port = String::new();
        let i = dir.rfind(':');
        let j = dir.rfind('/');
        if let Some(i) = i
            && j.is_none_or(|j| i > j)
        {
            port = dir[i + 1..].to_string();
            dir.truncate(i);
        }
        if mode(&dir) == Some(FileKind::Dir) {
            let rest = s.strip_prefix(dir.as_str()).unwrap_or(s);
            let cp = format!(":{port}");
            let rest = rest.strip_prefix(cp.as_str()).unwrap_or(rest);
            let dbname = trim_slash(rest).to_string();
            return (dir, port, dbname);
        }
        match j {
            Some(j) => dir.truncate(j),
            None => dir.clear(),
        }
    }
    (s.to_string(), String::new(), String::new())
}

/// Go `dburl.resolveType`.
fn resolve_type(name: &str) -> Option<&'static str> {
    let mut s = name;
    if let Some(i) = s.rfind('?')
        && mode(&s[..i]).is_some()
    {
        s = &s[..i];
    }
    let mut dir = s.to_string();
    while !dir.is_empty() && dir != "/" && dir != "." {
        let i = dir.rfind(':');
        let j = dir.rfind('/');
        if let Some(i) = i
            && j.is_none_or(|j| i > j)
        {
            dir.truncate(i);
        }
        match mode(&dir) {
            Some(FileKind::Dir) => return Some("postgres"),
            Some(FileKind::Socket) => return Some("mysql"),
            Some(FileKind::Other) => return None,
            None => {}
        }
        match j {
            Some(j) => dir.truncate(j),
            None => dir.clear(),
        }
    }
    None
}

/// Case-insensitive match like Go's `(?i)` regexp (simple folding, which also maps
/// U+212A KELVIN SIGN to `k` and U+017F LONG S to `s`).
fn fold_eq(s: &str, lower: &str) -> bool {
    let a: Vec<char> = s.chars().collect();
    let b: Vec<char> = lower.chars().collect();
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(&x, &y)| {
            x == y
                || (y.is_ascii_lowercase() && x == y.to_ascii_uppercase())
                || (y == 'k' && x == '\u{212A}')
                || (y == 's' && x == '\u{017F}')
        })
}

/// Go `dburl.SchemeType`.
pub fn scheme_type(name: &str) -> Result<&'static str> {
    if let Some(t) = resolve_type(name) {
        return Ok(t);
    }
    if let Some(buf) = gopath::read_header(name) {
        if buf.is_empty() {
            return Ok("sqlite3");
        }
        if buf.len() >= 12 && &buf[8..12] == b"DUCK" {
            return Ok("duckdb");
        }
        if buf.starts_with(b"SQLite format 3\0") {
            return Ok("sqlite3");
        }
        return Err(Error::go("unknown file header"));
    }
    let ext = gopath::ext(name);
    if fold_eq(ext, ".duckdb") {
        return Ok("duckdb");
    }
    if fold_eq(ext, ".db") || fold_eq(ext, ".sqlite") || fold_eq(ext, ".sqlite3") {
        return Ok("sqlite3");
    }
    Err(Error::go("unknown file extension"))
}

/// The address printed for a `*url.Userinfo` in [`DbUrl::go_syntax`] (Go prints a heap
/// address such as `0xc000012345`, different on every run).
pub const USERINFO_ADDR: &str = "0xc000010000";

impl DbUrl {
    fn opaque_or_path(&self) -> &str {
        if self.url.opaque.is_empty() {
            &self.url.path
        } else {
            &self.url.opaque
        }
    }

    fn build_opaque(&self) -> String {
        let mut s = String::new();
        if let Some(ui) = &self.url.user {
            s.push_str(&ui.string());
            s.push('@');
        }
        s.push_str(self.opaque_or_path());
        if !self.url.raw_query.is_empty() {
            s.push('?');
            s.push_str(&self.url.raw_query);
        }
        if !self.url.fragment.is_empty() {
            s.push('#');
            s.push_str(&self.url.fragment);
        }
        s
    }

    fn check_transport(&mut self, allowed: u8, explicit: bool) -> Result<()> {
        if explicit || self.transport != "tcp" {
            let t = self.transport.as_str();
            let ok = allowed != TRANSPORT_NONE
                && ((allowed & TRANSPORT_ANY != 0 && !t.is_empty())
                    || (allowed & TRANSPORT_TCP != 0 && t == "tcp")
                    || (allowed & TRANSPORT_UDP != 0 && t == "udp")
                    || (allowed & TRANSPORT_UNIX != 0 && t == "unix"));
            if !ok {
                return Err(Error::go("invalid transport protocol"));
            }
        }
        Ok(())
    }

    /// Go `dburl.URL.String`.
    pub fn string(&self) -> String {
        Url {
            scheme: self.original_scheme.clone(),
            opaque: self.url.opaque.clone(),
            user: self.url.user.clone(),
            host: self.url.host.clone(),
            path: self.url.path.clone(),
            raw_path: self.url.raw_path.clone(),
            raw_query: self.url.raw_query.clone(),
            fragment: self.url.fragment.clone(),
            ..Default::default()
        }
        .string()
    }

    /// Go `dburl.URL.Short`.
    pub fn short(&self) -> String {
        if self.url.scheme.is_empty() {
            return String::new();
        }
        let mut s = lookup(&self.url.scheme)
            .map(|d| d.short)
            .unwrap_or("")
            .to_string();
        if self.transport != "tcp" && !self.transport.is_empty() {
            s.push('+');
            s.push_str(&self.transport);
        }
        s.push(':');
        if let Some(ui) = &self.url.user
            && !ui.username.is_empty()
        {
            s.push_str(&ui.username);
            s.push('@');
        }
        s.push_str(&self.url.host);
        if !self.url.path.is_empty() && self.url.path != "/" {
            s.push_str(&self.url.path);
        }
        s.push_str(&self.url.opaque);
        s
    }

    /// Go `fmt.Sprintf("%#v", u)` for a `*dburl.URL`. With userinfo Go prints the
    /// `*url.Userinfo`'s heap address, which differs between runs; the port prints the
    /// fixed placeholder [`USERINFO_ADDR`] there (deterministic, documented; G).
    pub fn go_syntax(&self) -> Result<String> {
        let u = &self.url;
        let q = go_quote;
        let hp = match &self.host_port_db {
            None => "[]string(nil)".to_string(),
            Some(v) => {
                let items: Result<Vec<String>> = v.iter().map(|x| go_quote(x)).collect();
                format!("[]string{{{}}}", items?.join(", "))
            }
        };
        Ok(format!(
            "&dburl.URL{{URL:url.URL{{Scheme:{}, Opaque:{}, User:{}, Host:{}, Path:{}, Fragment:{}, RawQuery:{}, RawPath:{}, RawFragment:{}, ForceQuery:{}, OmitHost:{}}}, OriginalScheme:{}, Transport:{}, SchemeName:{}, Driver:{}, Dialect:{}, DSN:{}, hostPortDB:{}}}",
            q(&u.scheme)?,
            q(&u.opaque)?,
            if self.url.user.is_some() {
                format!("(*url.Userinfo)({USERINFO_ADDR})")
            } else {
                "(*url.Userinfo)(nil)".to_string()
            },
            q(&u.host)?,
            q(&u.path)?,
            q(&u.fragment)?,
            q(&u.raw_query)?,
            q(&u.raw_path)?,
            q(&u.raw_fragment)?,
            u.force_query,
            u.omit_host,
            q(&self.original_scheme)?,
            q(&self.transport)?,
            q(&self.scheme_name)?,
            q(&self.driver)?,
            q(&self.dialect)?,
            q(&self.dsn)?,
            hp
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dsn(s: &str) -> (String, String) {
        match parse(s).unwrap() {
            Parsed::Url(u) => (u.driver, u.dsn),
            Parsed::Foreign(f) => panic!("foreign {f}"),
        }
    }

    #[test]
    fn dburlscheme_test_table() {
        // internal/dburlscheme/dburlscheme_test.go
        let tests = [
            (
                "pg://dbuser:dbpass@hostname:5432/dbname?sslmode=disable",
                "postgres",
                "dbname=dbname host=hostname password=dbpass port=5432 sslmode=disable user=dbuser",
            ),
            (
                "postgres://dbuser:dbpass@hostname:5432/dbname",
                "postgres",
                "dbname=dbname host=hostname password=dbpass port=5432 user=dbuser",
            ),
            (
                "postgresql://u:p@h/db",
                "postgres",
                "dbname=db host=h password=p user=u",
            ),
            (
                "rs://dbuser:dbpass@hostname:5439/dbname",
                "postgres",
                "postgres://dbuser:dbpass@hostname:5439/dbname",
            ),
            (
                "redshift://dbuser:dbpass@hostname:5432/dbname?sslmode=require",
                "postgres",
                "postgres://dbuser:dbpass@hostname:5432/dbname?sslmode=require",
            ),
            (
                "my://dbuser:dbpass@hostname:3306/dbname",
                "mysql",
                "dbuser:dbpass@tcp(hostname:3306)/dbname",
            ),
            (
                "mysql://dbuser:dbpass@hostname:3306/dbname?hide_auto_increment",
                "mysql",
                "dbuser:dbpass@tcp(hostname:3306)/dbname?hide_auto_increment=",
            ),
            (
                "maria://dbuser:dbpass@hostname:3306/dbname",
                "mysql",
                "dbuser:dbpass@tcp(hostname:3306)/dbname",
            ),
            (
                "mariadb://dbuser:dbpass@hostname:3306/dbname?parseTime=true",
                "mysql",
                "dbuser:dbpass@tcp(hostname:3306)/dbname?parseTime=true",
            ),
            (
                "clickhouse://default@localhost/testdb",
                "clickhouse",
                "clickhouse://default@localhost:9000/testdb",
            ),
            (
                "ch://u:p@h:9000/db",
                "clickhouse",
                "clickhouse://u:p@h:9000/db",
            ),
            (
                "ch+http://u:p@h:8123/db",
                "clickhouse",
                "http://u:p@h:8123/db",
            ),
            ("ch+https://u:p@h/db", "clickhouse", "https://u:p@h/db"),
            (
                "rs://u:p@h:5439/db?options=-c%20a%3D1&options=-c%20b%3D2",
                "postgres",
                "postgres://u:p@h:5439/db?options=-c+a%3D1+-c+b%3D2",
            ),
            (
                "cockroachdb://u:p@h:26257/db?sslmode=disable",
                "postgres",
                "postgres://u:p@h:26257/db?sslmode=disable",
            ),
            (
                "cr://u@h/db?options=-c%20a%3D1&options=-c%20b%3D2",
                "postgres",
                "postgres://u@h:26257/db?options=-c+a%3D1+-c+b%3D2&sslmode=disable",
            ),
            ("memsql://u:p@h/db", "mysql", "u:p@tcp(h)/db"),
            ("tidb://u:p@h/db", "mysql", "u:p@tcp(h)/db"),
            (
                "ti://u:p@h:4000/db?parseTime=false",
                "mysql",
                "u:p@tcp(h:4000)/db?parseTime=false",
            ),
            ("vitess://u:p@h/db", "mysql", "u:p@tcp(h)/db"),
            ("vt://u:p@h:3306/db", "mysql", "u:p@tcp(h:3306)/db"),
            (
                "ms://u:p@h/db",
                "sqlserver",
                "sqlserver://u:p@h/?database=db",
            ),
            (
                "ms://u:p@h/db?fedauth=ActiveDirectoryDefault",
                "azuresql",
                "sqlserver://u:p@h/?database=db&fedauth=ActiveDirectoryDefault",
            ),
            (
                "azuresql://cid:secret@host/mydb",
                "azuresql",
                "sqlserver://cid:secret@host/?database=mydb",
            ),
            (
                "sf://alice:secret@myaccount/mydb/myschema",
                "snowflake",
                "alice:secret@myaccount/mydb/myschema",
            ),
            (
                "sf://alice@myaccount/mydb/myschema?authenticator=externalbrowser",
                "snowflake",
                "alice@myaccount/mydb/myschema?authenticator=externalbrowser",
            ),
            (
                "snowflake://alice@myaccount/mydb/myschema?authenticator=SNOWFLAKE_JWT&privateKey=abc",
                "snowflake",
                "alice@myaccount/mydb/myschema?authenticator=SNOWFLAKE_JWT&privateKey=abc",
            ),
        ];
        for (input, driver, want) in tests {
            let (d, s) = dsn(input);
            assert_eq!(d, driver, "{input}");
            assert_eq!(s, want, "{input}");
        }
    }
}
