//! The part of mongo-go-driver v1.17's connection string parser (`x/mongo/driver/connstring`,
//! through `options.Client().ApplyURI`) the port supports: `mongodb://` with one host, user
//! name and password, a database, and the options `authSource`, `authMechanism`
//! (SCRAM-SHA-1 / SCRAM-SHA-256) and `appName`. Options the driver does not know are ignored
//! as in Go (tbls' own `sampleSize` and `multipleFieldType` are such options). Every other
//! known option, `mongodb+srv://`, several hosts, TLS and every other auth mechanism are
//! [`Error::Unsupported`].

use schema_rs::{Error, Result};

use crate::scram::Mechanism;

/// What the port uses from a parsed connection string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnString {
    pub host: String,
    pub port: u16,
    /// `Some` when the URI asks for authentication.
    pub auth: Option<Auth>,
    pub app_name: Option<String>,
}

/// Credentials from the URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub username: String,
    pub password: String,
    /// `authSource`, else the URI's database, else `admin`.
    pub source: String,
    /// `None`: negotiate (SCRAM-SHA-256 when the server lists it for the user, else SCRAM-SHA-1).
    pub mechanism: Option<Mechanism>,
}

/// Connection string keys mongo-go-driver v1.17 knows (`ConnString.addOption`), lower case.
const KNOWN: &[&str] = &[
    "appname",
    "authmechanism",
    "authmechanismproperties",
    "authsource",
    "compressors",
    "connect",
    "directconnection",
    "connecttimeoutms",
    "heartbeatintervalms",
    "heartbeatfrequencyms",
    "journal",
    "loadbalanced",
    "localthresholdms",
    "maxidletimems",
    "maxpoolsize",
    "minpoolsize",
    "maxconnecting",
    "readconcernlevel",
    "readpreference",
    "readpreferencetags",
    "maxstaleness",
    "maxstalenessseconds",
    "replicaset",
    "retrywrites",
    "retryreads",
    "servermonitoringmode",
    "serverselectiontimeoutms",
    "sockettimeoutms",
    "srvmaxhosts",
    "srvservicename",
    "ssl",
    "tls",
    "sslclientcertificatekeyfile",
    "tlscertificatekeyfile",
    "sslclientcertificatekeypassword",
    "tlscertificatekeyfilepassword",
    "tlscertificatefile",
    "tlsprivatekeyfile",
    "sslinsecure",
    "tlsinsecure",
    "sslcertificateauthorityfile",
    "tlscafile",
    "timeoutms",
    "tlsdisableocspendpointcheck",
    "w",
    "wtimeoutms",
    "wtimeout",
    "zlibcompressionlevel",
    "zstdcompressionlevel",
];

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Go `url.PathUnescape` / `url.QueryUnescape` (`plus`: '+' becomes ' '). Escape errors are
/// Unsupported (Go's message quotes the bad escape).
fn unescape(s: &str, plus: bool) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let (Some(h), Some(l)) = (
                    b.get(i + 1).copied().and_then(unhex),
                    b.get(i + 2).copied().and_then(unhex),
                ) else {
                    return Err(unsupported(
                        "an invalid URL escape in the connection string",
                    ));
                };
                out.push(h << 4 | l);
                i += 3;
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| unsupported("a connection string part that is not UTF-8"))
}

fn parse_error(msg: &str) -> Error {
    Error::Go(format!("error parsing uri: {msg}"))
}

/// Parse a connection string like `options.Client().ApplyURI(uri)` does (the error is what
/// `mongo.Connect` returns).
pub fn parse(original: &str) -> Result<ConnString> {
    let uri = if original.starts_with("mongodb+srv://") {
        return Err(unsupported("mongodb+srv:// (DNS SRV/TXT lookups)"));
    } else if let Some(rest) = original.strip_prefix("mongodb://") {
        rest
    } else {
        return Err(parse_error(r#"scheme must be "mongodb" or "mongodb+srv""#));
    };
    let mut uri = uri;
    let mut userinfo = None;
    if let Some(idx) = uri.find('@') {
        let ui = &uri[..idx];
        uri = &uri[idx + 1..];
        let (user, pass) = match ui.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (ui, None),
        };
        if user.contains('/') {
            return Err(parse_error("unescaped slash in username"));
        }
        let username = unescape(user, false)?;
        let pass = pass.unwrap_or_default();
        if pass.contains(':') {
            return Err(parse_error("unescaped colon in password"));
        }
        if pass.contains('/') {
            return Err(parse_error("unescaped slash in password"));
        }
        let password = unescape(pass, false)?;
        if !ui.contains(':') {
            return Err(unsupported("a user name without a password"));
        }
        userinfo = Some((username, password));
    }
    let mut hosts = uri;
    if let Some(idx) = uri.find(['/', '?', '@']) {
        match uri.as_bytes()[idx] {
            b'@' => return Err(parse_error("unescaped @ sign in user info")),
            b'?' => return Err(parse_error("must have a / before the query ?")),
            _ => {}
        }
        hosts = &uri[..idx];
    }
    let host_list: Vec<&str> = hosts.split(',').filter(|h| !h.is_empty()).collect();
    let [host] = host_list.as_slice() else {
        return Err(unsupported("no host or several hosts (topology discovery)"));
    };
    let host = unescape(host, true)?;
    let (host, port) = split_host_port(&host)?;
    let rest = &uri[hosts.len()..];

    // extractDatabaseFromURI
    let mut database = String::new();
    let mut query = "";
    if !rest.is_empty() {
        if !rest.starts_with('/') {
            return Err(parse_error(
                "must have a / separator between hosts and path",
            ));
        }
        let r = &rest[1..];
        let (db, q) = match r.find('?') {
            Some(i) => (&r[..i], &r[i..]),
            None => (r, ""),
        };
        database = unescape(db, true)?;
        query = q;
    }
    let mut auth_source = None;
    let mut auth_mechanism = None;
    let mut app_name = None;
    if let Some(q) = query.strip_prefix('?') {
        for pair in q.split(['&', ';']).filter(|p| !p.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                return Err(parse_error("invalid option"));
            };
            if k.is_empty() {
                return Err(parse_error("invalid option"));
            }
            let key = unescape(k, true)?;
            let value = unescape(v, true)?;
            if !key.is_ascii() {
                // strings.ToLower is Unicode-aware (e.g. U+212A KELVIN SIGN lowers to 'k').
                return Err(unsupported("a non-ASCII connection string option key"));
            }
            let lower = key.to_ascii_lowercase();
            match lower.as_str() {
                "appname" => app_name = Some(value),
                "authsource" => auth_source = Some(value),
                "authmechanism" => auth_mechanism = Some(value),
                k if KNOWN.contains(&k) => {
                    return Err(unsupported(format!(
                        "the connection string option {key:?} (only authSource, authMechanism and appName are ported)"
                    )));
                }
                _ => {} // unknown options are ignored by the driver
            }
        }
    } else if !query.is_empty() {
        return Err(parse_error(
            "must have a ? separator between path and query",
        ));
    }
    if auth_source.as_deref() == Some("") {
        return Err(unsupported("an empty authSource"));
    }
    // auth.CreateAuthenticator looks the name up case-sensitively.
    let mechanism = match auth_mechanism.as_deref() {
        None | Some("") => None,
        Some("SCRAM-SHA-1") => Some(Mechanism::Sha1),
        Some("SCRAM-SHA-256") => Some(Mechanism::Sha256),
        Some(_) => return Err(unsupported("an auth mechanism other than SCRAM-SHA-1/256")),
    };
    let auth = match userinfo {
        Some((username, password)) => {
            if username.is_empty() || password.is_empty() {
                return Err(unsupported("an empty user name or password"));
            }
            let source = auth_source.unwrap_or_else(|| {
                if database.is_empty() {
                    "admin".to_string()
                } else {
                    database.clone()
                }
            });
            Some(Auth {
                username,
                password,
                source,
                mechanism,
            })
        }
        None => {
            if auth_source.is_some() || auth_mechanism.is_some() {
                return Err(unsupported("auth options without credentials"));
            }
            None
        }
    };
    Ok(ConnString {
        host,
        port,
        auth,
        app_name,
    })
}

/// `net.SplitHostPort` with the default port 27017 (the subset without IPv6 brackets).
fn split_host_port(h: &str) -> Result<(String, u16)> {
    if h.contains(['[', ']']) {
        return Err(unsupported("an IPv6 host literal"));
    }
    match h.split_once(':') {
        None => Ok((h.to_string(), 27017)),
        Some((host, port)) => {
            if host.is_empty() || port.contains(':') {
                return Err(unsupported("an unusual host"));
            }
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.len() > 5 {
                return Err(unsupported("a port that is not a plain number"));
            }
            let p: u32 = port
                .parse()
                .map_err(|_| unsupported("a port that is not a plain number"))?;
            match u16::try_from(p) {
                Ok(p) if p > 0 => Ok((host.to_string(), p)),
                _ => Err(unsupported("a port out of range")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_dsn() {
        let c =
            parse("mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin&sampleSize=3")
                .unwrap();
        assert_eq!(c.host, "localhost");
        assert_eq!(c.port, 27017);
        let a = c.auth.unwrap();
        assert_eq!(
            (a.username.as_str(), a.password.as_str(), a.source.as_str()),
            ("mongoadmin", "secret", "admin")
        );
        assert_eq!(a.mechanism, None);
    }

    #[test]
    fn defaults() {
        let c = parse("mongodb://u:p%40ss@db/mydb").unwrap();
        assert_eq!(c.port, 27017);
        let a = c.auth.unwrap();
        assert_eq!(a.password, "p@ss");
        assert_eq!(a.source, "mydb");
        let c = parse("mongodb://u:p@db/?authMechanism=SCRAM-SHA-1").unwrap();
        let a = c.auth.unwrap();
        assert_eq!(a.source, "admin");
        assert_eq!(a.mechanism, Some(Mechanism::Sha1));
        assert_eq!(parse("mongodb://db:1/x").unwrap().auth, None);
    }

    #[test]
    fn go_errors() {
        let e = |u: &str| match parse(u) {
            Err(Error::Go(m)) => m,
            other => panic!("{u}: {other:?}"),
        };
        assert_eq!(
            e("mongo://a/b"),
            r#"error parsing uri: scheme must be "mongodb" or "mongodb+srv""#
        );
        assert_eq!(
            e("mongodb://a/b:c@h/d"),
            "error parsing uri: unescaped slash in username"
        );
        assert_eq!(
            e("mongodb://a:b:c@h/d"),
            "error parsing uri: unescaped colon in password"
        );
        assert_eq!(
            e("mongodb://h?x=1"),
            "error parsing uri: must have a / before the query ?"
        );
        assert_eq!(e("mongodb://h/d?x"), "error parsing uri: invalid option");
    }

    #[test]
    fn unsupported_cases() {
        for u in [
            "mongodb+srv://h/d",
            "mongodb://h1,h2/d",
            "mongodb://h/d?tls=true",
            "mongodb://h/d?replicaSet=rs0",
            "mongodb://u:p@h/d?authMechanism=PLAIN",
            "mongodb://u@h/d",
            "mongodb://[::1]:27017/d",
            "mongodb://h:0/d",
            "mongodb://h/d?authSource=admin",
        ] {
            assert!(matches!(parse(u), Err(Error::Unsupported(_))), "{u}");
        }
    }
}
