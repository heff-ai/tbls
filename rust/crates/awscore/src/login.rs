//! aws-sdk-go-v2 `credentials/logincreds` (v1.21.0): the refresh of an expired `aws login`
//! session. `signin:CreateOAuth2Token` (restJson1, anonymous) with a DPoP proof (ES256 JWT
//! signed with the session's `dpopKey`, `signDPOP` at the end of the finalize step, so once
//! per attempt), then the token is updated, validated and written back to the cache file.

use std::cell::RefCell;

use base64::Engine as _;
use gcpauth::gojson;

use crate::awscfg::Credentials;
use crate::client::{Client, OpError, OpRequest, OpResponse, OpResult};
use crate::goerr::GoError;
use crate::rt::{Nanos, Runtime, SECOND};
use crate::schema;
use crate::sjson::{self, Val};

/// `loginToken` after `Validate` (the fields Go keeps and writes back).
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub account_id: String,
    pub expires_at: Nanos,
    pub token_type: String,
    pub refresh_token: String,
    pub identity_token: String,
    pub client_id: String,
    pub dpop_key: String,
}

fn go<T>(t: impl Into<String>) -> OpResult<T> {
    Err(OpError::Go(GoError::text(t)))
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `json.MarshalIndent(v, "", "  ")` of a flat struct of strings / one int / one nested
/// struct, as the DPoP header and payload are.
enum J<'a> {
    S(&'a str),
    I(i64),
    O(Vec<(&'a str, J<'a>)>),
}

fn indent(out: &mut String, v: &J<'_>, depth: usize) {
    match v {
        J::S(s) => gojson::append_string(out, s),
        J::I(n) => out.push_str(&n.to_string()),
        J::O(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&"  ".repeat(depth + 1));
                gojson::append_string(out, k);
                out.push_str(": ");
                indent(out, v, depth + 1);
            }
            if !m.is_empty() {
                out.push('\n');
                out.push_str(&"  ".repeat(depth));
            }
            out.push('}');
        }
    }
}

fn jsonb64(v: &J<'_>) -> String {
    let mut s = String::new();
    indent(&mut s, v, 0);
    b64(s.as_bytes())
}

/// `parseKey`: `pem.Decode` then `x509.ParseECPrivateKey(block.Bytes)`; a key that is not
/// PEM makes Go dereference a nil block (D7: Go's panic, exit 2).
fn parse_key(pem: &str) -> Result<gcpauth::keys::Signer, OpError> {
    let Some(der) = pem_block(pem.as_bytes()) else {
        return Err(OpError::Unsupported(godiag::crash::nil_dereference()));
    };
    gcpauth::keys::parse_ec_private_key(&der).map_err(|e| {
        OpError::Go(GoError::text(format!(
            "parse key: parse ec private key: {e}"
        )))
    })
}

/// `pem.Decode(data)`'s first block bytes (None: no block).
fn pem_block(data: &[u8]) -> Option<Vec<u8>> {
    gcpauth::keys::pem_decode(data)
}

/// `mkdpop(token, htu)`: the DPoP proof (`sign dpop: ...` texts are added by the caller).
fn mkdpop(rt: &Runtime, t: &Token, htu: &str) -> Result<String, OpError> {
    let key = parse_key(&t.dpop_key)?;
    let Some((x, y)) = key.ec_public_xy() else {
        // ParseECPrivateKey only returns ECDSA keys.
        return Err(OpError::Go(GoError::text("parse key: not an ECDSA key")));
    };
    let header = jsonb64(&J::O(vec![
        ("typ", J::S("dpop+jwt")),
        ("alg", J::S("ES256")),
        (
            "jwk",
            J::O(vec![
                ("kty", J::S("EC")),
                ("x", J::S(&b64(&x))),
                ("y", J::S(&b64(&y))),
                ("crv", J::S("P-256")),
            ]),
        ),
    ]));
    let jti = rt.uuid();
    let payload = jsonb64(&J::O(vec![
        ("jti", J::S(&jti)),
        ("htm", J::S("POST")),
        ("htu", J::S(htu)),
        ("iat", J::I(rt.now().div_euclid(SECOND))),
    ]));
    let msg = format!("{header}.{payload}");
    match key.sign_sha256_raw(msg.as_bytes(), 32) {
        Ok(gcpauth::keys::RawSig::Ok(sig)) => Ok(format!("{msg}.{}", b64(&sig))),
        // A key on a curve larger than P-256: `r.FillBytes(sig[0:32])` panics in Go.
        Ok(gcpauth::keys::RawSig::TooSmall) => Err(OpError::Unsupported(godiag::crash::panic(
            "math/big: buffer too small to fit value",
        ))),
        Err(e) => Err(OpError::Go(GoError::text(format!("sign: {e}")))),
    }
}

/// Go's `time.Time.MarshalJSON` (RFC 3339 with nanoseconds, trailing zeros trimmed) of a
/// time in the local zone (`sdk.NowTime().Add(...)`).
fn rfc3339_nano_local(t: Nanos) -> String {
    let secs = t.div_euclid(SECOND);
    let nanos = t.rem_euclid(SECOND);
    let off = i64::from(gohttp::gotime::local_offset_at(secs).unwrap_or(0));
    let (y, mo, d, h, mi, s) = crate::rt::civil(secs + off);
    let mut out = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
    if nanos != 0 {
        let f = format!("{nanos:09}");
        out.push('.');
        out.push_str(f.trim_end_matches('0'));
    }
    if off == 0 {
        out.push('Z');
    } else {
        let sign = if off < 0 { '-' } else { '+' };
        let a = off.abs();
        out.push_str(&format!("{sign}{:02}:{:02}", a / 3600, (a % 3600) / 60));
    }
    out
}

/// `json.Marshal(token)` (no trailing newline).
fn marshal(t: &Token) -> String {
    let mut o = String::from("{\"accessToken\":{");
    let s = |o: &mut String, k: &str, v: &str, first: bool| {
        if !first {
            o.push(',');
        }
        gojson::append_string(o, k);
        o.push(':');
        gojson::append_string(o, v);
    };
    s(&mut o, "accessKeyId", &t.access_key_id, true);
    s(&mut o, "secretAccessKey", &t.secret_access_key, false);
    s(&mut o, "sessionToken", &t.session_token, false);
    s(&mut o, "accountId", &t.account_id, false);
    s(
        &mut o,
        "expiresAt",
        &rfc3339_nano_local(t.expires_at),
        false,
    );
    o.push('}');
    s(&mut o, "tokenType", &t.token_type, false);
    s(&mut o, "refreshToken", &t.refresh_token, false);
    s(&mut o, "identityToken", &t.identity_token, false);
    s(&mut o, "clientId", &t.client_id, false);
    s(&mut o, "dpopKey", &t.dpop_key, false);
    o.push('}');
    o
}

/// `saveToken`: `os.OpenFile(path, O_RDWR|O_CREATE|O_TRUNC, 0600)` (aws.Config's
/// `RestrictFilePermissions` is still unset when the login provider is built, so the
/// provider always restricts), then one write.
fn save(path: &str, t: &Token) -> OpResult<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let p = crate::env::os_path(path);
    let perr = |op: &str, e: &std::io::Error| match crate::awscfg::path_error(op, path, e) {
        schema_rs::Error::Go(t) => OpError::Go(GoError::text(t)),
        schema_rs::Error::Unsupported(u) => crate::client::failure(u),
    };
    let mut f = o.open(&p).map_err(|e| perr("open", &e))?;
    f.write_all(marshal(t).as_bytes())
        .map_err(|e| perr("write", &e))
}

/// `(*loginToken).Validate` after an update.
fn validate(t: &Token) -> Result<(), &'static str> {
    for (v, m) in [
        (&t.access_key_id, "missing accessToken.accessKeyId"),
        (&t.secret_access_key, "missing accessToken.secretAccessKey"),
        (&t.session_token, "missing accessToken.sessionToken"),
        (&t.account_id, "missing accessToken.accountId"),
    ] {
        if v.is_empty() {
            return Err(m);
        }
    }
    if t.expires_at == crate::rt::civil_zero() {
        return Err("missing accessToken.expiresAt");
    }
    for (v, m) in [
        (&t.client_id, "missing clientId"),
        (&t.refresh_token, "missing refreshToken"),
        (&t.dpop_key, "missing dpopKey"),
    ] {
        if v.is_empty() {
            return Err(m);
        }
    }
    Ok(())
}

/// `toAccessDeniedError`.
fn access_denied_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "TOKEN_EXPIRED" => "login session has expired, please reauthenticate",
        "USER_CREDENTIALS_CHANGED" => "login session password has changed, please reauthenticate",
        "INSUFFICIENT_PERMISSIONS" => {
            "insufficient permissions, you may be missing permissions for the CreateOAuth2Token action"
        }
        _ => return None,
    })
}

/// The refresh part of `Provider.Retrieve` (the token was loaded and validated, and its
/// access token has expired).
pub fn refresh(rt: &Runtime, path: &str, signin: &Client, mut t: Token) -> OpResult<Credentials> {
    let model = schema::model().ok_or_else(|| crate::client::internal(schema::MODELS_MISSING))?;
    let body = sjson::struct_of_strings(&[
        ("clientId", &t.client_id),
        ("grantType", "refresh_token"),
        ("refreshToken", &t.refresh_token),
    ]);
    let req = OpRequest {
        op: "CreateOAuth2Token",
        method: "POST",
        path: "/v1/token".into(),
        query: Vec::new(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.into_bytes(),
        anonymous: true,
        resource_arn: None,
        retry_codes: Vec::new(),
    };
    // The modeled AccessDeniedException's `error` member (`errors.As` in Retrieve).
    let denied: RefCell<Option<(String, String)>> = RefCell::new(None);
    let de = |r: &OpResponse<'_>| -> OpResult<Option<Val>> {
        *denied.borrow_mut() = None;
        if !(200..300).contains(&r.status) {
            let e = crate::proto::json_error(model, "signin", r, true);
            if let OpError::Go(g) = &e
                && g.error_code()
                    .is_some_and(|(c, m)| m && c == "AccessDeniedException")
            {
                let v = if r.body.is_empty() {
                    Val::Struct(Vec::new())
                } else {
                    crate::proto::json_output(
                        model,
                        "com.amazonaws.signin#AccessDeniedException",
                        r.body,
                        true,
                    )
                    .unwrap_or(Val::Struct(Vec::new()))
                };
                *denied.borrow_mut() = Some((
                    v.str("error").unwrap_or_default().to_string(),
                    v.str("message").unwrap_or_default().to_string(),
                ));
            }
            return Err(e);
        }
        // @httpPayload: an empty payload leaves TokenOutput nil.
        if r.body.is_empty() {
            return Ok(None);
        }
        crate::proto::json_output(
            model,
            "com.amazonaws.signin#CreateOAuth2TokenResponseBody",
            r.body,
            true,
        )
        .map(Some)
    };
    let tok = t.clone();
    let dpop = |hreq: &mut gohttp::http::Request| -> Result<(), String> {
        match mkdpop(rt, &tok, &hreq.url.string()) {
            Ok(p) => {
                hreq.header.set("DPoP", &p);
                Ok(())
            }
            Err(OpError::Go(e)) => Err(format!("sign dpop: {e}")),
            // A Go crash (D7): the first line is raised; the attempt fails with its text.
            Err(OpError::Unsupported(u)) => Err(u),
        }
    };
    let out = match signin.invoke_with(rt, &req, &de, Some(&dpop)) {
        Ok(o) => o,
        Err(e) => {
            if godiag::crash::raised() {
                return Err(OpError::Unsupported(match e {
                    OpError::Go(g) => g.to_string(),
                    OpError::Unsupported(u) => u,
                }));
            }
            let e = match (e, denied.borrow().clone()) {
                (OpError::Go(_), Some((code, msg))) => match access_denied_text(&code) {
                    Some(t) => OpError::Go(GoError::text(t)),
                    None => OpError::Go(GoError::text(format!("AccessDeniedException: {msg}"))),
                },
                (e, _) => e,
            };
            return Err(match e {
                OpError::Go(g) => OpError::Go(g.prefix("create oauth2 token: ")),
                u => u,
            });
        }
    };
    // (*loginToken).Update
    let Some(out) = out else {
        return go("update token: missing TokenOutput in CreateOAuth2Token response");
    };
    let Some(at) = out.get("accessToken") else {
        return go("update token: missing AccessToken in CreateOAuth2Token response");
    };
    let Some(expires_in) = out.int("expiresIn") else {
        return go("update token: missing ExpiresIn in CreateOAuth2Token response");
    };
    t.access_key_id = at.str("accessKeyId").unwrap_or_default().to_string();
    t.secret_access_key = at.str("secretAccessKey").unwrap_or_default().to_string();
    t.session_token = at.str("sessionToken").unwrap_or_default().to_string();
    t.expires_at = rt.now().saturating_add(expires_in.saturating_mul(SECOND));
    t.refresh_token = out.str("refreshToken").unwrap_or_default().to_string();
    if let Err(m) = validate(&t) {
        return go(format!("update token: {m}"));
    }
    save(path, &t).map_err(|e| match e {
        OpError::Go(g) => OpError::Go(g.prefix("save token: ")),
        u => u,
    })?;
    Ok(Credentials {
        access_key_id: t.access_key_id,
        secret_access_key: t.secret_access_key,
        session_token: t.session_token,
        account_id: t.account_id,
        expires: Some(t.expires_at),
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn indent_as_go() {
        let mut s = String::new();
        indent(
            &mut s,
            &J::O(vec![
                ("typ", J::S("dpop+jwt")),
                ("jwk", J::O(vec![("kty", J::S("EC"))])),
                ("iat", J::I(5)),
                ("htu", J::S("https://x/a?b&c")),
            ]),
            0,
        );
        assert_eq!(
            s,
            "{\n  \"typ\": \"dpop+jwt\",\n  \"jwk\": {\n    \"kty\": \"EC\"\n  },\n  \"iat\": 5,\n  \"htu\": \"https://x/a?b\\u0026c\"\n}"
        );
    }

    /// A loopback signin endpoint: replies in order; records request line, headers, body.
    fn server(
        replies: Vec<(u16, String)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let mut replies = replies.into_iter();
            for c in l.incoming() {
                let Ok(c) = c else { break };
                let mut r = BufReader::new(c.try_clone().expect("clone"));
                let mut w = c;
                loop {
                    let mut req = String::new();
                    if r.read_line(&mut req).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut len = 0usize;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        req.push_str(&h);
                    }
                    let mut body = vec![0; len];
                    let _ = r.read_exact(&mut body);
                    req.push_str(&String::from_utf8_lossy(&body));
                    seen2.lock().expect("lock").push(req);
                    let Some((status, body)) = replies.next() else {
                        return;
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = w.write_all(resp.as_bytes());
                }
            }
        });
        (addr, seen)
    }

    /// A P-256 SEC 1 key in PEM, assembled at run time.
    fn dpop_key() -> String {
        let mut d = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        d.extend((1..=32u8).collect::<Vec<_>>());
        d.extend([
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        let b = base64::engine::general_purpose::STANDARD.encode(&d);
        let kind = ["EC", "PRIVATE", "KEY"].join(" ");
        format!("-----BEGIN {kind}-----\n{b}\n-----END {kind}-----\n")
    }

    fn token() -> Token {
        Token {
            access_key_id: "AKOLD".into(),
            secret_access_key: "old-secret".into(),
            session_token: "old-session".into(),
            account_id: "012345678901".into(),
            expires_at: 1_765_000_000 * SECOND - 60 * SECOND,
            token_type: "aws_sigv4".into(),
            refresh_token: "r1".into(),
            identity_token: "i".into(),
            client_id: "arn:aws:signin:::devtools/same-device".into(),
            dpop_key: dpop_key(),
        }
    }

    fn signin(addr: &str) -> Client {
        let cfg = crate::awscfg::ClientCfg {
            region: "us-east-1".into(),
            sources_env: crate::env::Env::fixed(&[(
                "AWS_ENDPOINT_URL_SIGNIN",
                &format!("http://{addr}"),
            )]),
            ..Default::default()
        };
        crate::creds::client_for(crate::client::Svc::Signin, &cfg, 0).expect("client")
    }

    /// A refresh as logincreds does it: CreateOAuth2Token with a DPoP proof, the token
    /// updated and written back (0600), the new credentials returned.
    #[test]
    fn refresh_as_go() {
        let (addr, seen) = server(vec![(
            200,
            r#"{"accessToken":{"accessKeyId":"AKNEW","secretAccessKey":"new-secret","sessionToken":"new-session"},"tokenType":"aws_sigv4","expiresIn":900,"refreshToken":"r2"}"#.into(),
        )]);
        let dir = std::env::temp_dir().join(format!("awscore-login-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("t.json").to_string_lossy().into_owned();
        let rt = Runtime::fixed(1_765_000_000, false);
        let c = refresh(&rt, &path, &signin(&addr), token()).expect("refresh");
        assert_eq!(
            (
                c.access_key_id.as_str(),
                c.session_token.as_str(),
                c.expires
            ),
            ("AKNEW", "new-session", Some(1_765_000_900 * SECOND))
        );
        let req = seen.lock().expect("lock")[0].clone();
        assert!(req.starts_with("POST /v1/token HTTP/1.1\r\n"), "{req}");
        assert!(req.ends_with(r#"{"clientId":"arn:aws:signin:::devtools/same-device","grantType":"refresh_token","refreshToken":"r1"}"#), "{req}");
        assert!(!req.contains("Authorization"), "anonymous: {req}");
        let dpop = req
            .lines()
            .find_map(|l| l.strip_prefix("Dpop: "))
            .expect("DPoP header");
        let parts: Vec<&str> = dpop.split('.').collect();
        assert_eq!(parts.len(), 3);
        let dec = |s: &str| {
            String::from_utf8(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s)
                    .expect("b64"),
            )
            .expect("utf8")
        };
        let h = dec(parts[0]);
        assert!(h.starts_with("{\n  \"typ\": \"dpop+jwt\",\n  \"alg\": \"ES256\",\n  \"jwk\": {\n    \"kty\": \"EC\",\n    \"x\": \""), "{h}");
        let p = dec(parts[1]);
        assert!(
            p.contains(&format!("\"htm\": \"POST\",\n  \"htu\": \"http://{addr}/v1/token\",\n  \"iat\": 1765000000\n}}")),
            "{p}"
        );
        // The ES256 signature verifies with the header's JWK.
        let field = |k: &str| {
            let i = h.find(&format!("\"{k}\": \"")).expect(k) + k.len() + 5;
            let v = &h[i..];
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&v[..v.find('"').expect("end")])
                .expect("b64")
        };
        let mut sec1 = vec![4u8];
        sec1.extend(field("x"));
        sec1.extend(field("y"));
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("jwk");
        let sig = p256::ecdsa::Signature::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[2])
                .expect("sig"),
        )
        .expect("sig");
        use p256::ecdsa::signature::Verifier as _;
        vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .expect("verifies");
        let saved = std::fs::read_to_string(&path).expect("saved");
        assert!(saved.starts_with(r#"{"accessToken":{"accessKeyId":"AKNEW","secretAccessKey":"new-secret","sessionToken":"new-session","accountId":"012345678901","expiresAt":"2025-12-06T"#), "{saved}");
        assert!(saved.contains(r#","tokenType":"aws_sigv4","refreshToken":"r2","identityToken":"i","clientId":"arn:aws:signin:::devtools/same-device","dpopKey":""#), "{saved}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// AccessDeniedException's known codes become logincreds' texts; others are the modeled
    /// error itself; a missing refresh token in the response fails validation.
    #[test]
    fn refresh_errors_as_go() {
        let rt = Runtime::fixed(1_765_000_000, false);
        let path = std::env::temp_dir()
            .join(format!("awscore-login-e-{}.json", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let (addr, _) = server(vec![
            (400, r#"{"__type":"AccessDeniedException","error":"TOKEN_EXPIRED","message":"m"}"#.into()),
            (400, r#"{"__type":"AccessDeniedException","error":"invalid_grant","message":"nope"}"#.into()),
            (200, r#"{"accessToken":{"accessKeyId":"A","secretAccessKey":"S","sessionToken":"T"},"expiresIn":5}"#.into()),
            (200, String::new()),
        ]);
        let text = |r: OpResult<Credentials>| match r {
            Err(OpError::Go(g)) => g.to_string(),
            other => panic!("{other:?}"),
        };
        let s = signin(&addr);
        assert_eq!(
            text(refresh(&rt, &path, &s, token())),
            "create oauth2 token: login session has expired, please reauthenticate"
        );
        assert_eq!(
            text(refresh(&rt, &path, &s, token())),
            "create oauth2 token: AccessDeniedException: nope"
        );
        assert_eq!(
            text(refresh(&rt, &path, &s, token())),
            "update token: missing refreshToken"
        );
        assert_eq!(
            text(refresh(&rt, &path, &s, token())),
            "update token: missing TokenOutput in CreateOAuth2Token response"
        );
        let mut bad = token();
        bad.dpop_key = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
            .replace("EC PRIVATE", &["EC", "PRIVATE"].join(" "));
        let e = text(refresh(&rt, &path, &s, bad));
        assert!(
            e.starts_with("create oauth2 token: operation error Signin: CreateOAuth2Token, sign dpop: parse key: parse ec private key: x509: failed to parse EC private key: "),
            "{e}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn access_denied_texts() {
        assert_eq!(
            access_denied_text("TOKEN_EXPIRED"),
            Some("login session has expired, please reauthenticate")
        );
        assert_eq!(access_denied_text("server_error"), None);
    }
}
