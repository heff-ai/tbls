//! Native Okta authentication (`authenticator=https://<account>.okta.com`, gosnowflake
//! `authokta.go`: `authenticateBySAML`, `postAuthSAML`, `postAuthOKTA`, `getSSO`,
//! `postBackURL`, `isPrefixEqual`): HTTP requests only, no browser. It runs inside the login
//! request's body creator, as in Go, so every login retry repeats it.

use datasource_rs::neturl::{self, Url, Values};
use serde_json::Value;

use crate::auth::LoginInput;
use crate::errors::{
    ERR_CODE_FAILED_TO_CONNECT, ERR_CODE_SERVICE_UNAVAILABLE, Error, Result,
    SQL_STATE_CONNECTION_REJECTED, SQL_STATE_CONNECTION_WAS_NOT_ESTABLISHED, SnowflakeError, go,
    unsupported,
};
use crate::gojson::GoType::Str;
use crate::gojson::{GoType, JsonWriter, StructDef, field, field_bool, field_str};
use crate::responses::{AUTH_RESPONSE, AUTH_RESPONSE_MAIN, AUTH_RESPONSE_TYPE};
use crate::rest::{AUTHENTICATOR_REQUEST_PATH, Rest, RetryCfg};
use crate::rng::new_uuid;

pub const ERR_CODE_IDP_CONNECTION_ERROR: i64 = 260005;
pub const ERR_CODE_SSO_URL_NOT_MATCH: i64 = 260006;
pub const ERR_FAILED_TO_AUTH_SAML: i64 = 261005;
pub const ERR_FAILED_TO_AUTH_OKTA: i64 = 261006;
pub const ERR_FAILED_TO_GET_SSO: i64 = 261007;

static AUTH_OKTA_RESPONSE: StructDef = StructDef {
    name: "authOKTAResponse",
    type_string: "gosnowflake.authOKTAResponse",
    fields: &[("cookieToken", Str), ("sessionToken", Str)],
};
static AUTH_OKTA_RESPONSE_TYPE: GoType = GoType::Struct(&AUTH_OKTA_RESPONSE);

/// Go `strings.TrimSpace` (`unicode.IsSpace` is the White_Space property, as Rust's).
pub fn go_trim_space(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}

/// fmt's `%v` of a `[]byte`: `[60 104 116]`.
pub fn bytes_v(b: &[u8]) -> String {
    let parts: Vec<String> = b.iter().map(u8::to_string).collect();
    format!("[{}]", parts.join(" "))
}

fn url_err(e: datasource_rs::Error) -> Error {
    match e {
        datasource_rs::Error::Go(m) => go(m),
        datasource_rs::Error::Unsupported(r) => unsupported(r),
    }
}

/// `url.Parse(s)`: the URL or Go's `*url.Error`.
fn parse_url(s: &str) -> Result<Url> {
    neturl::parse(s).map_err(url_err)
}

/// `isPrefixEqual`.
fn is_prefix_equal(u1: &Url, u2: &Url) -> bool {
    let port = |u: &Url| {
        let p = u.port().to_string();
        if p.is_empty() && u.scheme == "https" {
            "443".to_string()
        } else {
            p
        }
    };
    u1.hostname() == u2.hostname() && port(u1) == port(u2) && u1.scheme == u2.scheme
}

pub(crate) fn okta_headers() -> Vec<(String, String)> {
    vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "application/json".to_string()),
        ("User-Agent".to_string(), crate::rest::user_agent()),
    ]
}

/// The step-1 body: `authRequest` with `newAuthRequestClientEnvironment()` (+ the
/// application) and the authenticator URL.
fn saml_request_body(input: &LoginInput) -> Vec<u8> {
    let cfg = input.cfg;
    let mut w = JsonWriter::new();
    w.begin_object();
    w.key("data");
    w.begin_object_value();
    w.key("CLIENT_APP_ID");
    w.string("Go");
    w.key("CLIENT_APP_VERSION");
    w.string(crate::rest::SNOWFLAKE_GO_DRIVER_VERSION);
    w.key("SVN_REVISION");
    w.string("");
    w.key("ACCOUNT_NAME");
    w.string(&cfg.account);
    w.key("AUTHENTICATOR");
    w.string(&cfg.okta_url);
    crate::auth::write_client_env(
        &mut w,
        input.env,
        &crate::auth::ClientEnvFields {
            application: &cfg.application,
            application_path: "",
            ocsp_mode: "",
            oauth_type: "",
            cert_revocation_check_mode: "",
            platform_disabled: false,
        },
    );
    w.end_object();
    w.end_object();
    w.finish().into_bytes()
}

/// `postAuthSAML` (`authokta.go`): POST `/session/authenticator-request` (also used by
/// external browser sign-in to get the IdP URL and proof key): the decoded `authResponse`.
pub(crate) fn post_auth_saml(rest: &Rest, body: Vec<u8>) -> Result<Value> {
    let headers = okta_headers();
    let mut params = Values::new();
    params.insert("requestId".to_string(), vec![new_uuid()]);
    let full = rest.full_url(AUTHENTICATOR_REQUEST_PATH, Some(&params));
    rest.logger.info(
        "authokta.go:226",
        &format!("fullURL: {}", full.string()),
        None,
    );
    let resp = rest.post(
        full.clone(),
        &headers,
        body,
        rest.login_timeout,
        RetryCfg::Nil,
        None,
    )?;
    let respd = match resp.status {
        200 => match crate::rest::decode_resp(&resp, &AUTH_RESPONSE_TYPE) {
            Ok(v) => v,
            Err(Error::Go(m)) => {
                rest.logger.error(
                    "authokta.go:240",
                    &format!("failed to decode JSON. err: {m}"),
                    None,
                );
                return Err(go(m));
            }
            Err(e) => return Err(e),
        },
        502..=504 => {
            return Err(SnowflakeError::with_state(
                ERR_CODE_SERVICE_UNAVAILABLE,
                SQL_STATE_CONNECTION_WAS_NOT_ESTABLISHED,
                format!(
                    "service is unavailable. check your connectivity. you may need a proxy server. HTTP: {}, URL: {}",
                    resp.status,
                    full.string()
                ),
            )
            .into());
        }
        401 | 403 => {
            return Err(SnowflakeError::with_state(
                ERR_CODE_FAILED_TO_CONNECT,
                SQL_STATE_CONNECTION_REJECTED,
                format!(
                    "failed to connect to db. verify account name is correct. HTTP: {}, URL: {}",
                    resp.status,
                    full.string()
                ),
            )
            .into());
        }
        s => {
            rest.read_body_or_log(&resp, "authokta.go:265", None)?;
            return Err(SnowflakeError::with_state(
                ERR_FAILED_TO_AUTH_SAML,
                SQL_STATE_CONNECTION_REJECTED,
                format!(
                    "failed to auth via SAML for unknown reason. HTTP: {s}, URL: {}",
                    full.string()
                ),
            )
            .into());
        }
    };
    Ok(respd)
}

/// `authenticateBySAML`: the SAML response (the IdP's HTML page).
pub fn authenticate_by_saml(rest: &Rest, input: &LoginInput) -> Result<Vec<u8>> {
    let cfg = input.cfg;
    let okta_url = parse_url(&cfg.okta_url)?;
    let headers = okta_headers();
    let lg = &rest.logger;
    lg.info(
        "authokta.go:63",
        "step 1: query GS to obtain IDP token and SSO url",
        None,
    );
    // newAuthRequestClientEnvironment
    lg.trace("auth.go:378", "minicore disabled at compile time", None);
    let body = saml_request_body(input);
    lg.info(
        "authokta.go:86",
        &format!("PARAMS for Auth: &map[], {}", restful_v(rest)),
        None,
    );
    // step 1: postAuthSAML
    let respd = post_auth_saml(rest, body)?;
    if !field_bool(&respd, &AUTH_RESPONSE, "success") {
        rest.logger
            .error("authokta.go:92", "Authentication FAILED", None);
        rest.set_tokens("", "", -1);
        let code = field_str(&respd, &AUTH_RESPONSE, "code");
        let n = crate::gostrconv::atoi(&code)?;
        return Err(SnowflakeError::with_state(
            n,
            SQL_STATE_CONNECTION_REJECTED,
            field_str(&respd, &AUTH_RESPONSE, "message"),
        )
        .into());
    }
    // step 2: the token and SSO URLs must have the authenticator's prefix.
    lg.info(
        "authokta.go:104",
        "step 2: validate Token and SSO URL has the same prefix as oktaURL",
        None,
    );
    let data = field(&respd, &AUTH_RESPONSE, "data")
        .cloned()
        .unwrap_or(Value::Null);
    let token_url_s = field_str(&data, &AUTH_RESPONSE_MAIN, "tokenUrl");
    let sso_url_s = field_str(&data, &AUTH_RESPONSE_MAIN, "ssoUrl");
    let token_url = match neturl::parse(&token_url_s) {
        Ok(u) => u,
        Err(datasource_rs::Error::Go(_)) => {
            return Err(go(format!("failed to parse token URL. {token_url_s}")));
        }
        Err(e) => return Err(url_err(e)),
    };
    let sso_url = match neturl::parse(&sso_url_s) {
        Ok(u) => u,
        Err(datasource_rs::Error::Go(_)) => {
            return Err(go(format!("failed to parse SSO URL. {sso_url_s}")));
        }
        Err(e) => return Err(url_err(e)),
    };
    if !is_prefix_equal(&okta_url, &sso_url) || !is_prefix_equal(&okta_url, &token_url) {
        return Err(SnowflakeError::with_state(
            ERR_CODE_IDP_CONNECTION_ERROR,
            SQL_STATE_CONNECTION_REJECTED,
            format!(
                "failed to verify URLs. authenticator: {}, token URL:{token_url_s}, SSO URL:{sso_url_s}",
                okta_url.string()
            ),
        )
        .into());
    }
    // step 3: postAuthOKTA
    lg.info(
        "authokta.go:121",
        "step 3: query IDP token url to authenticate and retrieve access token",
        None,
    );
    let mut w = JsonWriter::new();
    w.begin_object();
    w.key("username");
    w.string(&cfg.user);
    w.key("password");
    w.string(&cfg.password);
    w.end_object();
    lg.info("authokta.go:284", &format!("fullURL: {token_url_s}"), None);
    let target = parse_url(&token_url_s)?;
    let resp = rest.post(
        target,
        &headers,
        w.finish().into_bytes(),
        rest.login_timeout,
        RetryCfg::Nil,
        None,
    )?;
    let respa = if resp.status == 200 {
        match crate::rest::decode_resp(&resp, &AUTH_OKTA_RESPONSE_TYPE) {
            Ok(v) => v,
            Err(Error::Go(m)) => {
                rest.logger.error(
                    "authokta.go:302",
                    &format!("failed to decode JSON. err: {m}"),
                    None,
                );
                return Err(go(m));
            }
            Err(e) => return Err(e),
        }
    } else {
        rest.read_body_or_log(&resp, "authokta.go:309", None)?;
        lg.info(
            "authokta.go:312",
            &format!("HTTP: {}, URL: {token_url_s}", resp.status),
            None,
        );
        lg.info(
            "authokta.go:313",
            &format!(
                "Header names: {}",
                crate::gofmt::header_names(&resp.headers)
            ),
            None,
        );
        return Err(SnowflakeError::with_state(
            ERR_FAILED_TO_AUTH_OKTA,
            SQL_STATE_CONNECTION_REJECTED,
            format!(
                "failed to auth via OKTA for unknown reason. HTTP: {}, URL: {token_url_s}",
                resp.status
            ),
        )
        .into());
    };
    // step 4: getSSO
    lg.info(
        "authokta.go:134",
        "step 4: query IDP URL snowflake app to get SAML response",
        None,
    );
    let session = field_str(&respa, &AUTH_OKTA_RESPONSE, "sessionToken");
    let one_time = if session.is_empty() {
        field_str(&respa, &AUTH_OKTA_RESPONSE, "cookieToken")
    } else {
        session
    };
    let mut q = Values::new();
    q.insert(
        "RelayState".to_string(),
        vec!["/some/deep/link".to_string()],
    );
    q.insert("onetimetoken".to_string(), vec![one_time]);
    let mut sso_full = parse_url(&sso_url_s)?;
    sso_full.raw_query = neturl::values_encode(&q);
    lg.info(
        "authokta.go:335",
        &format!("fullURL: {}", sso_full.string()),
        None,
    );
    let resp = rest.get(
        sso_full.clone(),
        &[("accept".to_string(), "*/*".to_string())],
        rest.login_timeout,
        None,
    )?;
    rest.read_body_or_log(&resp, "authokta.go:347", None)?;
    if resp.status != 200 {
        lg.info(
            "authokta.go:353",
            &format!("HTTP: {}, URL: {} ", resp.status, sso_full.string()),
            None,
        );
        lg.info(
            "authokta.go:354",
            &format!(
                "Header names: {}",
                crate::gofmt::header_names(&resp.headers)
            ),
            None,
        );
        return Err(SnowflakeError::with_state(
            ERR_FAILED_TO_GET_SSO,
            SQL_STATE_CONNECTION_REJECTED,
            format!(
                "failed to auth via OKTA for unknown reason. HTTP: {}, URL: {}",
                resp.status,
                sso_full.string()
            ),
        )
        .into());
    }
    let bd = resp.body;
    // step 5: the form's post-back URL must be Snowflake's.
    if cfg.disable_saml_url_check != crate::config::Bool::True {
        lg.info(
            "authokta.go:162",
            "step 5: validate post_back_url matches Snowflake URL",
            None,
        );
        let tgt = post_back_url(&bd)?;
        let orig = rest.base_url();
        lg.info(
            "authokta.go:169",
            &format!("tgtURL: {}, origURL: {}", tgt.string(), orig.string()),
            None,
        );
        if !is_prefix_equal(&tgt, &orig) {
            return Err(SnowflakeError::with_state(
                ERR_CODE_SSO_URL_NOT_MATCH,
                SQL_STATE_CONNECTION_REJECTED,
                format!(
                    "SSO URL didn't match. expected: {}, got: {}",
                    tgt.string(),
                    orig.string()
                ),
            )
            .into());
        }
    }
    Ok(bd)
}

/// `%v` of the `*snowflakeRestful` (its pointers print as Go's addresses: fixed ones here).
pub fn restful_v(rest: &Rest) -> String {
    let p = crate::gofmt::POINTER;
    let mut s = format!(
        "&{{{} {} {} {} {} {} {p} {p} {p} <nil> <nil>",
        rest.host,
        rest.port,
        rest.protocol,
        rest.login_timeout,
        rest.request_timeout,
        rest.max_retry_count
    );
    for _ in 0..12 {
        s.push(' ');
        s.push_str(p);
    }
    s.push('}');
    s
}

/// `postBackURL`.
fn post_back_url(html: &[u8]) -> Result<Url> {
    let find = |h: &[u8], n: &[u8]| h.windows(n.len()).position(|w| w == n);
    let Some(i0) = find(html, b"<form") else {
        return Err(go(format!(
            "failed to find a form tag in HTML response: {}",
            bytes_v(html)
        )));
    };
    let Some(i) = find(&html[i0..], b"action=\"") else {
        return Err(go(format!(
            "failed to find action field in HTML response: {}",
            bytes_v(&html[i0..])
        )));
    };
    let idx = i + i0;
    let Some(end) = find(&html[idx + 8..], b"\"") else {
        return Err(go(format!(
            "failed to find the end of action field: {}",
            bytes_v(&html[idx + 8..])
        )));
    };
    // string(bytes): a Go string (ADR-018).
    let raw = schema_rs::gostr::from_go_bytes(&html[idx + 8..idx + 8 + end]).into_owned();
    parse_url(&html_unescape(&raw)?)
}

/// Windows-1252 code points `html.UnescapeString` maps numeric references 0x80..0x9F to.
const REPLACEMENT_TABLE: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// `html.UnescapeString` (`html/escape.go`, `unescapeEntity` with `attribute` false) over
/// the Go string's bytes, with Go's entity tables ([`crate::htmlentity`]).
fn html_unescape(s: &str) -> Result<String> {
    let b = schema_rs::gostr::unescape(s);
    if !b.contains(&b'&') {
        return Ok(s.to_string());
    }
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut src = 0usize;
    let push_rune = |out: &mut Vec<u8>, x: u32| {
        let c = char::from_u32(x).unwrap_or('\u{FFFD}');
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    };
    let entity = |name: &[u8]| -> Option<u32> {
        let name = std::str::from_utf8(name).ok()?;
        crate::htmlentity::ENTITY
            .binary_search_by(|(k, _)| k.cmp(&name))
            .ok()
            .map(|i| crate::htmlentity::ENTITY[i].1)
    };
    let entity2 = |name: &[u8]| -> Option<(u32, u32)> {
        let name = std::str::from_utf8(name).ok()?;
        crate::htmlentity::ENTITY2
            .binary_search_by(|(k, _, _)| k.cmp(&name))
            .ok()
            .map(|i| {
                (
                    crate::htmlentity::ENTITY2[i].1,
                    crate::htmlentity::ENTITY2[i].2,
                )
            })
    };
    while src < b.len() {
        if b[src] != b'&' {
            out.push(b[src]);
            src += 1;
            continue;
        }
        let t = &b[src..];
        if t.len() <= 1 {
            out.push(b'&');
            src += 1;
            continue;
        }
        let mut i = 1usize;
        if t[i] == b'#' {
            if t.len() <= 3 {
                out.push(b'&');
                src += 1;
                continue;
            }
            i += 1;
            let mut hex = false;
            if t[i] == b'x' || t[i] == b'X' {
                hex = true;
                i += 1;
            }
            // `x` is a rune (int32): the arithmetic wraps as Go's does.
            let mut x: i32 = 0;
            while i < t.len() {
                let c = t[i];
                i += 1;
                let d = match c {
                    b'0'..=b'9' => Some(i32::from(c - b'0')),
                    b'a'..=b'f' if hex => Some(i32::from(c - b'a') + 10),
                    b'A'..=b'F' if hex => Some(i32::from(c - b'A') + 10),
                    _ => None,
                };
                if let Some(d) = d {
                    x = x.wrapping_mul(if hex { 16 } else { 10 }).wrapping_add(d);
                    continue;
                }
                if c != b';' {
                    i -= 1;
                }
                break;
            }
            if i <= 3 {
                out.push(b'&');
                src += 1;
                continue;
            }
            let v = if (0x80..=0x9F).contains(&x) {
                REPLACEMENT_TABLE[(x - 0x80) as usize] as u32
            } else if x <= 0 || (0xD800..=0xDFFF).contains(&x) || x > 0x10FFFF {
                0xFFFD
            } else {
                x as u32
            };
            push_rune(&mut out, v);
            src += i;
            continue;
        }
        while i < t.len() {
            let c = t[i];
            i += 1;
            if c.is_ascii_alphanumeric() {
                continue;
            }
            if c != b';' {
                i -= 1;
            }
            break;
        }
        let name = &t[1..i];
        if !name.is_empty() {
            if let Some(x) = entity(name) {
                push_rune(&mut out, x);
                src += i;
                continue;
            }
            if let Some((x, y)) = entity2(name) {
                push_rune(&mut out, x);
                push_rune(&mut out, y);
                src += i;
                continue;
            }
            let max = (name.len() - 1).min(crate::htmlentity::LONGEST_WITHOUT_SEMICOLON);
            let mut matched = false;
            for j in (2..=max).rev() {
                if let Some(x) = entity(&name[..j]) {
                    push_rune(&mut out, x);
                    src += j + 1;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        out.extend_from_slice(&t[..i]);
        src += i;
    }
    Ok(schema_rs::gostr::from_go_bytes(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `html.UnescapeString` outputs recorded from Go 1.27.3.
    #[test]
    fn html_unescape_matches_go() {
        let cases = [
            ("a&amp;b", "a&b"),
            ("&lt;&gt", "<>"),
            ("&notit;", "\u{ac}it;"),
            ("&notin;", "\u{2209}"),
            ("&#65;&#x42;&#X43", "ABC"),
            ("&#;", "&#;"),
            ("&#x;", "\u{fffd}"),
            ("&#128;", "\u{20ac}"),
            ("&#0;", "\u{fffd}"),
            ("&#55296;", "\u{fffd}"),
            ("&#99999999999;", "\u{fffd}"),
            ("&AElig", "\u{c6}"),
            ("&NotEqualTilde;", "\u{2242}\u{338}"),
            ("&bogus;", "&bogus;"),
            ("&", "&"),
            ("&#", "&#"),
            ("&#1", "&#1"),
            ("&ampx", "&x"),
            ("a&amp=b", "a&=b"),
        ];
        for (input, want) in cases {
            assert_eq!(html_unescape(input).unwrap(), want, "{input}");
        }
    }

    #[test]
    fn post_back() {
        let u = post_back_url(
            b"<html><form method=\"post\" action=\"https&#x3a;&#x2f;&#x2f;acc.snowflakecomputing.com&#x2f;fed&#x2f;login\">",
        )
        .unwrap();
        assert_eq!(u.string(), "https://acc.snowflakecomputing.com/fed/login");
        assert_eq!(
            post_back_url(b"<p>").unwrap_err(),
            go("failed to find a form tag in HTML response: [60 112 62]")
        );
    }

    #[test]
    fn trim() {
        assert_eq!(go_trim_space(" \u{a0}x\t\u{3000}"), "x");
    }
}
