//! Credential redaction for every diagnostic the Rust tbls prints beyond Go's own output
//! (`DEBUG=1` cause chains and backtraces, the DEBUG panic hook).
//!
//! What is removed (replaced by `xxxxx`, as Go's `url.URL.Redacted` writes a password, or by a
//! `[REDACTED ...]` marker):
//!
//! - URL userinfo: `scheme://user:pass@host` keeps the user name (`user:xxxxx@`); a userinfo
//!   without a password (often a token, `github://TOKEN@...`) is replaced whole. The same for
//!   go-sql-driver DSNs (`user:pass@tcp(host)/db`).
//! - `key=value` / `key: value` / `"key": "value"` pairs whose key names a secret (password,
//!   passwd, pwd, secret, token, api key, private key, passphrase, passcode, signature, `sig`,
//!   SAS, account/shared access keys, AWS secret keys and session tokens), in URL queries,
//!   libpq/ADO connection strings, JSON and INI-style text.
//! - HTTP header lines carrying credentials (`Authorization`, `Proxy-Authorization`,
//!   `Cookie`, `Set-Cookie`, API-key and token headers) and `Bearer`/`Basic` credentials
//!   anywhere.
//! - PEM private key blocks (complete or cut off).
//! - JWTs and well-known token formats (GitHub, Databricks PATs, AWS access key ids, Google
//!   API keys, Slack).
//! - The value of every environment variable whose name says it holds a secret (for example
//!   `PGPASSWORD`, `MYSQL_PWD`, `AWS_SECRET_ACCESS_KEY`, `DATABRICKS_TOKEN`,
//!   `AZURE_CLIENT_SECRET`, `GITHUB_TOKEN`), wherever it appears.

use std::sync::OnceLock;

use regex::Regex;

/// The marker that replaces a password or a secret value.
pub const MASK: &str = "xxxxx";

struct Rules {
    pem: Regex,
    url_userinfo: Regex,
    url_bad_port: Regex,
    bare_userinfo: Regex,
    header_line: Regex,
    auth_scheme: Regex,
    json_pair: Regex,
    pair: Regex,
    jwt: Regex,
    token_formats: Regex,
}

/// Key names that hold secrets (matched case-insensitively as a whole key or as its last
/// `_`/`-`/`.`-separated part, so `client_secret`, `AWS_SECRET_ACCESS_KEY` and `x-api-key`
/// match while `tokenizer` or `keyspace` do not).
const SECRET_KEY: &str = r"(?:[A-Za-z0-9]+[_.\-])*(?:password|passwd|pwd|pass|passphrase|passcode|secret|secret[_\-]?access[_\-]?key|secretkey|token|session[_\-]?token|api[_\-]?key|apikey|private[_\-]?key|privatekey|private[_\-]?key[_\-]?(?:pwd|passphrase|password)|sig|signature|sas|account[_\-]?key|accountkey|shared[_\-]?access[_\-]?key|sharedaccesskey|shared[_\-]?access[_\-]?signature|sharedaccesssignature|access[_\-]?key|credentials?[_\-]?json|security[_\-]?token)";

fn rules() -> Option<&'static Rules> {
    static RULES: OnceLock<Option<Rules>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            Some(Rules {
                pem: Regex::new(
                    r"(?s)-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
                )
                .ok()?,
                // Go's url.Parse: the userinfo ends at the LAST `@` of the authority (a
                // password may hold an unescaped `@`).
                url_userinfo: Regex::new(
                    r#"([A-Za-z][A-Za-z0-9+.\-]*://)([^/?#\s"'<>]*)@"#,
                )
                .ok()?,
                // A password holding `/`, `?` or `#` unescaped: Go reads `user:pa` as a host
                // and an invalid port (`invalid port ":pa" after host`) and echoes the URL.
                url_bad_port: Regex::new(
                    r#"([A-Za-z][A-Za-z0-9+.\-]*://)([^:/?#@\s"'<>]+):([^\s"'<>]*)@"#,
                )
                .ok()?,
                bare_userinfo: Regex::new(
                    r#"(^|[\s"'(=,;])([^\s:/@"'()=,;]+):([^\s@"'/]+)@"#,
                )
                .ok()?,
                header_line: Regex::new(
                    r"(?im)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-goog-api-key|x-amz-security-token|x-databricks-[a-z\-]*token|x-ms-[a-z\-]*token|x-snowflake-[a-z\-]*token)(\s*[:=]\s*)[^\r\n]*",
                )
                .ok()?,
                auth_scheme: Regex::new(
                    r"(?i)\b(bearer|basic|snowflake\s+token|digest|negotiate|ntlm)(\s+)[A-Za-z0-9._~+/=\-]{4,}",
                )
                .ok()?,
                json_pair: Regex::new(&format!(
                    r#"(?i)("{SECRET_KEY}"\s*:\s*)"(?:[^"\\]|\\.)*""#
                ))
                .ok()?,
                pair: Regex::new(&format!(
                    r#"(?i)(^|[^A-Za-z0-9_\-.])({SECRET_KEY})(\s*[=:]\s*)("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&;,"'){{}}\]]+)"#
                ))
                .ok()?,
                jwt: Regex::new(r"\beyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*")
                    .ok()?,
                token_formats: Regex::new(
                    r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|dapi[0-9a-f]{32}(?:-[0-9]+)?|dose[0-9a-f]{32}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|xox[abposr]-[A-Za-z0-9\-]{10,})\b",
                )
                .ok()?,
            })
        })
        .as_ref()
}

/// Whether an environment variable's name says its value is a secret.
pub fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if matches!(upper.as_str(), "PWD" | "OLDPWD") {
        return false;
    }
    const PARTS: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "_PWD",
        "PASSPHRASE",
        "PASSCODE",
        "SECRET",
        "TOKEN",
        "APIKEY",
        "API_KEY",
        "PRIVATE_KEY",
        "PRIVATEKEY",
        "ACCESS_KEY",
        "ACCOUNT_KEY",
        "SAS_",
        "CREDENTIALS_JSON",
    ];
    PARTS.iter().any(|p| upper.contains(p)) || upper.ends_with("_SAS") || upper == "SAS"
}

/// The values of secret environment variables (at least 4 bytes long, longest first so a
/// value containing another is masked whole).
fn env_secrets() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, val)| {
            let k = k.into_string().ok()?;
            let val = val.into_string().ok()?;
            (is_secret_env_name(&k) && val.trim().len() >= 4).then_some((k, val))
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.1.len()));
    v
}

/// Redacts `text` with the rules above and the current process environment.
pub fn redact(text: &str) -> String {
    redact_with_env(text, &env_secrets())
}

/// [`redact`] with an explicit list of `(name, value)` secrets (tests, and callers that know
/// more secrets than the environment holds).
pub fn redact_with_env(text: &str, secrets: &[(String, String)]) -> String {
    let mut s = text.to_string();
    for (name, value) in secrets {
        if !value.is_empty() && s.contains(value.as_str()) {
            s = s.replace(value.as_str(), &format!("[REDACTED ${name}]"));
        }
    }
    let Some(r) = rules() else {
        // The rules are constants; if they could not compile, print nothing that could hold a
        // secret.
        return "[diagnostic withheld: redaction rules unavailable]".into();
    };
    s = r
        .pem
        .replace_all(&s, "-----BEGIN ${1}----- [REDACTED] -----END ${1}-----")
        .into_owned();
    s = r
        .url_userinfo
        .replace_all(&s, |c: &regex::Captures<'_>| {
            let scheme = c.get(1).map_or("", |m| m.as_str());
            let info = c.get(2).map_or("", |m| m.as_str());
            match info.split_once(':') {
                Some((user, _)) if !user.is_empty() => format!("{scheme}{user}:{MASK}@"),
                _ => format!("{scheme}{MASK}@"),
            }
        })
        .into_owned();
    // The password prefixes Go also echoes as `invalid port ":<prefix>" after host`.
    let mut bad_ports: Vec<String> = Vec::new();
    s = r
        .url_bad_port
        .replace_all(&s, |c: &regex::Captures<'_>| {
            let whole = c.get(0).map_or("", |m| m.as_str());
            let scheme = c.get(1).map_or("", |m| m.as_str());
            let user = c.get(2).map_or("", |m| m.as_str());
            let rest = c.get(3).map_or("", |m| m.as_str());
            // What Go would read as the port: up to the first `/`, `?` or `#`. All digits (or
            // empty) is a real port, and the `@` belongs to the path or query: keep it.
            let port = rest.split(['/', '?', '#']).next().unwrap_or_default();
            if rest == MASK || port.bytes().all(|b| b.is_ascii_digit()) {
                whole.to_string()
            } else {
                bad_ports.push(port.to_string());
                format!("{scheme}{user}:{MASK}@")
            }
        })
        .into_owned();
    for port in bad_ports.iter().filter(|p| !p.is_empty()) {
        s = s.replace(
            &format!("invalid port \":{port}\" after host"),
            &format!("invalid port \":{MASK}\" after host"),
        );
    }
    s = r
        .bare_userinfo
        .replace_all(&s, |c: &regex::Captures<'_>| {
            let lead = c.get(1).map_or("", |m| m.as_str());
            let user = c.get(2).map_or("", |m| m.as_str());
            let pass = c.get(3).map_or("", |m| m.as_str());
            if pass == MASK {
                c.get(0).map_or(String::new(), |m| m.as_str().to_string())
            } else {
                format!("{lead}{user}:{MASK}@")
            }
        })
        .into_owned();
    s = r
        .header_line
        .replace_all(&s, "${1}${2}[REDACTED]")
        .into_owned();
    s = r
        .auth_scheme
        .replace_all(&s, "${1}${2}[REDACTED]")
        .into_owned();
    s = r
        .json_pair
        .replace_all(&s, format!("${{1}}\"{MASK}\"").as_str())
        .into_owned();
    s = r
        .pair
        .replace_all(&s, |c: &regex::Captures<'_>| {
            let lead = c.get(1).map_or("", |m| m.as_str());
            let key = c.get(2).map_or("", |m| m.as_str());
            let sep = c.get(3).map_or("", |m| m.as_str());
            let value = c.get(4).map_or("", |m| m.as_str());
            if value == MASK || value.starts_with("[REDACTED") {
                return format!("{lead}{key}{sep}{value}");
            }
            let quote = value
                .chars()
                .next()
                .filter(|q| *q == '"' || *q == '\'')
                .map(String::from)
                .unwrap_or_default();
            format!("{lead}{key}{sep}{quote}{MASK}{quote}")
        })
        .into_owned();
    s = r.jwt.replace_all(&s, "[REDACTED JWT]").into_owned();
    s = r
        .token_formats
        .replace_all(&s, "[REDACTED TOKEN]")
        .into_owned();
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> String {
        redact_with_env(s, &[])
    }

    #[test]
    fn url_passwords_and_userinfo() {
        assert_eq!(
            r("dial postgres://root:pgpass@localhost:5432/db?sslmode=disable"),
            "dial postgres://root:xxxxx@localhost:5432/db?sslmode=disable"
        );
        assert_eq!(
            r("github://ghtoken123@k1LoW/tbls/schema.json"),
            "github://xxxxx@k1LoW/tbls/schema.json"
        );
        assert_eq!(
            r("sf://user:p%40ss@acct/db/sch"),
            "sf://user:xxxxx@acct/db/sch"
        );
        assert_eq!(r("https://example.com/x"), "https://example.com/x");
        // Unescaped `@` in a password: Go's userinfo ends at the last `@` of the authority.
        assert_eq!(
            r(r#"parse "postgres://u:se@cret@x@127.0.0.1:abc/x": invalid port ":abc" after host"#),
            r#"parse "postgres://u:xxxxx@127.0.0.1:abc/x": invalid port ":abc" after host"#
        );
        // Unescaped `/` in a password: Go reads it as a host and an invalid port.
        assert_eq!(
            r(r#"parse "postgres://u:pw/z@h/x": invalid port ":pw" after host"#),
            r#"parse "postgres://u:xxxxx@h/x": invalid port ":xxxxx" after host"#
        );
        assert_eq!(r("mysql://u:p?w#x/y@h/db"), "mysql://u:xxxxx@h/db");
        // A real port, and an `@` in the path or query: nothing to hide.
        assert_eq!(
            r("https://example.com:8080/a@b?mail=x@y"),
            "https://example.com:8080/a@b?mail=x@y"
        );
        assert_eq!(r("https://h:/p@q"), "https://h:/p@q");
    }

    #[test]
    fn go_sql_driver_dsn() {
        assert_eq!(
            r("open root:mypass@tcp(127.0.0.1:3306)/testdb"),
            "open root:xxxxx@tcp(127.0.0.1:3306)/testdb"
        );
    }

    #[test]
    fn key_value_pairs() {
        assert_eq!(
            r("host=db user=u password=s3cret dbname=x"),
            "host=db user=u password=xxxxx dbname=x"
        );
        assert_eq!(
            r("server=h;user id=sa;Password=Str0ng!;database=d"),
            "server=h;user id=sa;Password=xxxxx;database=d"
        );
        assert_eq!(
            r("bq://p/d?access_token=ya29.abc&x=1"),
            "bq://p/d?access_token=xxxxx&x=1"
        );
        assert_eq!(
            r("aws_secret_access_key = abcdEFGH1234"),
            "aws_secret_access_key = xxxxx"
        );
        assert_eq!(
            r("https://acct.blob.core.windows.net/c?sv=1&sig=AbC%2Fd"),
            "https://acct.blob.core.windows.net/c?sv=1&sig=xxxxx"
        );
        assert_eq!(
            r("Endpoint=sb://h/;SharedAccessKeyName=n;SharedAccessSignature=sv%3D1"),
            "Endpoint=sb://h/;SharedAccessKeyName=n;SharedAccessSignature=xxxxx"
        );
        // Not secrets.
        assert_eq!(r("tokenizer=x keyspace=y"), "tokenizer=x keyspace=y");
        assert_eq!(r("user=alice"), "user=alice");
    }

    #[test]
    fn json_fields() {
        assert_eq!(
            r(r#"{"client_secret": "abc\"def", "client_id": "id"}"#),
            r#"{"client_secret": "xxxxx", "client_id": "id"}"#
        );
        assert_eq!(
            r(r#"{"refresh_token":"1//0g","type":"authorized_user"}"#),
            r#"{"refresh_token":"xxxxx","type":"authorized_user"}"#
        );
    }

    #[test]
    fn headers_and_auth_schemes() {
        assert_eq!(
            r("Authorization: Bearer abc.def.ghi\nAccept: */*"),
            "Authorization: [REDACTED]\nAccept: */*"
        );
        assert_eq!(r("cookie: a=b; c=d"), "cookie: [REDACTED]");
        assert_eq!(
            r("sent Bearer dapi0123 to host"),
            "sent Bearer [REDACTED] to host"
        );
        assert_eq!(
            r("X-Api-Key: k\nX-Databricks-Azure-SP-Management-Token: t"),
            "X-Api-Key: [REDACTED]\nX-Databricks-Azure-SP-Management-Token: [REDACTED]"
        );
    }

    #[test]
    fn private_keys_and_tokens() {
        let pem =
            "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAK\n-----END RSA PRIVATE KEY-----\nb";
        assert_eq!(
            r(pem),
            "a\n-----BEGIN RSA PRIVATE KEY----- [REDACTED] -----END RSA PRIVATE KEY-----\nb"
        );
        let cut = "-----BEGIN PRIVATE KEY-----\nMIIE";
        assert_eq!(
            r(cut),
            "-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----"
        );
        assert_eq!(
            r("tok eyJhbGciOi.eyJzdWIiOi.sig_part end"),
            "tok [REDACTED JWT] end"
        );
        // Fake tokens are assembled at run time so that secret scanners do not flag the source.
        let fake = format!(
            "using {}_0123456789abcdefghij and {}0123456789abcdef0123456789abcdef",
            "ghp", "dapi"
        );
        assert_eq!(r(&fake), "using [REDACTED TOKEN] and [REDACTED TOKEN]");
        assert_eq!(
            r(&format!("key {}ABCDEFGHIJKLMNOP", "AKIA")),
            "key [REDACTED TOKEN]"
        );
    }

    #[test]
    fn environment_values() {
        let env = vec![
            ("PGPASSWORD".to_string(), "hunter2!".to_string()),
            ("DATABRICKS_TOKEN".to_string(), "abcd1234".to_string()),
        ];
        assert_eq!(
            redact_with_env("auth failed for hunter2! with abcd1234", &env),
            "auth failed for [REDACTED $PGPASSWORD] with [REDACTED $DATABRICKS_TOKEN]"
        );
        assert!(is_secret_env_name("AWS_SECRET_ACCESS_KEY"));
        assert!(is_secret_env_name("MYSQL_PWD"));
        assert!(is_secret_env_name("AZURE_CLIENT_SECRET"));
        assert!(is_secret_env_name("GOOGLE_APPLICATION_CREDENTIALS_JSON"));
        assert!(!is_secret_env_name("PWD"));
        assert!(!is_secret_env_name("HOME"));
        assert!(!is_secret_env_name("PATH"));
    }

    #[test]
    fn idempotent() {
        for s in [
            "postgres://u:p@h/d password=x Authorization: Bearer abcdefgh",
            r#"{"token":"abc"} ghp_0123456789abcdefghij"#,
        ] {
            let once = r(s);
            assert_eq!(r(&once), once, "{s}");
        }
    }
}
