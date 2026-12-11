//! `google.golang.org/api/impersonate` v0.304.0 `CredentialsTokenSource`, as tbls calls it
//! (`TargetPrincipal`, `Scopes: [cloud-platform]`, `Lifetime` from
//! `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME`), including the old-auth
//! `transport/http` client whose base credentials come from
//! `google.FindDefaultCredentials`.

use std::sync::Arc;

use crate::authlib::{
    API_DEFAULT_SCOPES, GOOGLE_TOKEN_URL, body_text, get_quota_project, q, unmarshal, wrap,
};
use crate::duration;
use crate::gotime::parse_rfc3339;
use crate::http::{ClientProfile, HttpError, Request, Transport};
use crate::oauth2lib::{self, O2Creds, O2Err, Source};
use crate::structs::API_GENERATE_ACCESS_TOKEN_RESP;
use crate::token::Token;
use crate::{Ctx, Error, Result, go};

const IAM_CREDENTIALS_ENDPOINT: &str = "https://iamcredentials.googleapis.com";

/// Go `url.URL.String()`'s `EscapedPath()` for a path without `%`, `?` or `#`.
fn escaped_path(p: &str) -> String {
    let unreserved = |c: u8| c.is_ascii_alphanumeric() || b"-_.~".contains(&c);
    let path_ok = |c: u8| unreserved(c) || b"$&+,/:;=@".contains(&c);
    let valid_encoded = p.bytes().all(|c| path_ok(c) || b"!'()*[]".contains(&c));
    if valid_encoded {
        return p.to_string();
    }
    let mut out = String::new();
    for c in p.bytes() {
        if path_ok(c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// `URL.String()` of `IAM_CREDENTIALS_ENDPOINT + raw` after `url.Parse`, from the path on:
/// the escaped path, `?query`, `#fragment`; Err(the bad escape) when `%` is not followed by
/// two hex digits in the path or fragment.
fn url_string_of(raw: &str) -> std::result::Result<String, String> {
    let check = |s: &str| -> std::result::Result<Vec<u8>, String> {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(&c) = b.get(i) {
            if c == b'%' {
                let h = b.get(i + 1).copied().filter(u8::is_ascii_hexdigit);
                let l = b.get(i + 2).copied().filter(u8::is_ascii_hexdigit);
                match (h, l) {
                    (Some(h), Some(l)) => {
                        let v = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
                        out.push(v(h) << 4 | v(l));
                        i += 3;
                    }
                    _ => {
                        let bad = b.get(i..(i + 3).min(b.len())).unwrap_or_default();
                        return Err(String::from_utf8_lossy(bad).into_owned());
                    }
                }
            } else {
                out.push(c);
                i += 1;
            }
        }
        Ok(out)
    };
    let (rest, frag) = match raw.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (raw, None),
    };
    if let Some(f) = frag {
        check(f)?;
    }
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let decoded = check(path)?;
    let unreserved = |c: u8| c.is_ascii_alphanumeric() || b"-_.~".contains(&c);
    let path_ok = |c: u8| unreserved(c) || b"$&+,/:;=@".contains(&c);
    let valid_encoded = path
        .bytes()
        .all(|c| path_ok(c) || c == b'%' || b"!'()*[]".contains(&c));
    let mut out = if valid_encoded && !path.contains('%') {
        path.to_string()
    } else if valid_encoded {
        // RawPath kept when it is a valid encoding of the decoded path.
        path.to_string()
    } else {
        escaped_path(&String::from_utf8_lossy(&decoded))
    };
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    Ok(out)
}

/// The `*url.Error` text `http.Client.Do` returns when a RoundTripper fails.
fn url_error(method_op: &str, url_string: &str, err: &str) -> Result<String> {
    Ok(format!("{method_op} {}: {err}", q(url_string)?))
}

/// The old-auth HTTP client of `htransport.NewClient(ctx, WithDefaultAudience(iam),
/// WithDefaultScopes(cloud-platform))`: base credentials and quota project.
pub struct OldClient {
    pub creds: O2Creds,
    pub quota_project: String,
    /// The TLS client certificate of the client's transport (`defaultBaseTransport` with
    /// the certificate source), if any.
    pub client_cert: Option<crate::cert::ClientCert>,
}

/// `internal.Creds` / `baseCreds` for the impersonation client.
pub fn old_client(ctx: &Ctx) -> Result<OldClient> {
    // transport/http.NewClient: GetHTTPTransportConfigAndEndpoint first.
    let client_cert = crate::impersonation_client_cert(ctx)?;
    let scopes: Vec<String> = API_DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect();
    let found = oauth2lib::find_default_credentials(ctx, &scopes)?;
    let creds = if !found.json.is_empty() {
        // credentialsFromJSON(ctx, cred.JSON, ds, Unknown) with params.TokenURL.
        let c = oauth2lib::credentials_from_json_with_params(
            ctx,
            &found.json,
            &scopes,
            GOOGLE_TOKEN_URL,
        )?;
        // isSelfSignedJWTFlow: for a universe other than googleapis.com, a service account
        // signs its own JWT with the scopes (selfSignedJWTTokenSource).
        let ud = ctx.env.get("GOOGLE_CLOUD_UNIVERSE_DOMAIN");
        let is_sa = crate::gojson::unmarshal_struct(&found.json, &crate::structs::OAUTH2_TYPE_ONLY)
            .map_err(crate::authlib::decode_err)?
            .str("type")
            == "service_account";
        if !ud.is_empty() && ud != "googleapis.com" && is_sa {
            let ts = oauth2lib::jwt_access_token_source(ctx, &found.json, &scopes)?;
            oauth2lib::O2Creds { ts, ..c }
        } else {
            c
        }
    } else {
        found
    };
    let json = if creds.json.is_empty() {
        None
    } else {
        Some(creds.json.as_slice())
    };
    let quota_project = get_quota_project(ctx, json);
    Ok(OldClient {
        creds,
        quota_project,
        client_cert,
    })
}

/// `impersonatedTokenSource`.
pub struct Impersonated {
    ctx: Ctx,
    client: Arc<OldClient>,
    target: String,
    lifetime: String,
    scopes: Vec<String>,
}

impl Impersonated {
    fn token(&self) -> Result<Token> {
        let body = crate::authlib::generate_access_token_body(&[], &self.lifetime, &self.scopes);
        if self.target.bytes().any(|c| c < 0x20 || c == 0x7f) {
            let raw = format!(
                "{IAM_CREDENTIALS_ENDPOINT}/v1/projects/-/serviceAccounts/{}:generateAccessToken",
                self.target
            );
            return Err(go(format!(
                "impersonate: unable to create request: parse {}: net/url: invalid control character in URL",
                q(&raw)?
            )));
        }
        let path = format!(
            "/v1/projects/-/serviceAccounts/{}:generateAccessToken",
            self.target
        );
        let url = format!("{IAM_CREDENTIALS_ENDPOINT}{path}");
        // http.NewRequest's url.Parse: '#' starts the fragment, '?' the query, '%' escapes
        // (a bad one is the request's error).
        let url_string = match url_string_of(&path) {
            Ok(s) => format!("{IAM_CREDENTIALS_ENDPOINT}{s}"),
            Err(bad) => {
                return Err(go(format!(
                    "impersonate: unable to create request: parse {}: invalid URL escape {}",
                    q(&url)?,
                    q(&bad)?
                )));
            }
        };
        // oauth2.Transport: the base token first.
        let base = match self.client.creds.ts.token() {
            Ok(t) => t,
            Err(e) => {
                let inner = match e {
                    O2Err::Retrieve(r) => r.text()?,
                    O2Err::E(Error::Go(t)) => t,
                    O2Err::E(u) => return Err(u),
                };
                return Err(go(format!(
                    "impersonate: unable to generate access token: {}",
                    url_error("Post", &url_string, &inner)?
                )));
            }
        };
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                format!("{} {}", base.oauth2_type(), base.value),
            ),
        ];
        if !self.client.quota_project.is_empty() {
            headers.push((
                "X-Goog-User-Project".into(),
                self.client.quota_project.clone(),
            ));
        }
        let req = Request {
            method: "POST".into(),
            url,
            headers,
            body: Some(body.into_bytes()),
            profile: ClientProfile::ApiImpersonate,
            body_limit: Some(1 << 20),
        };
        let sent = match &self.client.client_cert {
            Some(c) => crate::http::WithClientCert::new(&self.ctx, c.clone()).round_trip(&req),
            None => self.ctx.http.round_trip(&req),
        };
        let resp = match sent {
            Ok(r) => r,
            Err(HttpError::NewRequest(t)) => {
                return Err(go(format!("impersonate: unable to create request: {t}")));
            }
            Err(HttpError::Do { text, .. }) => {
                return Err(go(format!(
                    "impersonate: unable to generate access token: {text}"
                )));
            }
            Err(HttpError::ReadBody(t)) => {
                return Err(go(format!("impersonate: unable to read body: {t}")));
            }
            Err(HttpError::Unsupported(u)) => {
                return Err(go(format!(
                    "impersonate: unable to generate access token: {u}"
                )));
            }
        };
        if !(200..=299).contains(&resp.status_code) {
            return Err(go(format!(
                "impersonate: status code {}: {}",
                resp.status_code,
                body_text(&resp.body)?
            )));
        }
        let r = unmarshal(&resp.body, &API_GENERATE_ACCESS_TOKEN_RESP)
            .map_err(|e| wrap("impersonate: unable to parse response: ", e))?;
        let expiry = parse_rfc3339(&r.str("expireTime")).map_err(|e| {
            go(format!(
                "impersonate: unable to parse expiry: {}",
                e.unwrap_or_default()
            ))
        })?;
        Ok(Token {
            value: r.str("accessToken"),
            token_type: String::new(),
            expiry: Some(expiry),
            token_source: String::new(),
        })
    }
}

struct ImpersonatedSource(Impersonated);

impl Source for ImpersonatedSource {
    fn token(&self) -> oauth2lib::O2Result<Token> {
        self.0.token().map_err(O2Err::E)
    }
}

/// `impersonate.CredentialsTokenSource(ctx, CredentialsConfig{TargetPrincipal: target,
/// Scopes: [cloud-platform], Lifetime: lifetime_ns})` as an oauth2 token source.
pub fn credentials_token_source(
    ctx: &Ctx,
    target: &str,
    lifetime_ns: i64,
) -> Result<Arc<dyn Source>> {
    if target.is_empty() {
        return Err(go("impersonate: a target service account must be provided"));
    }
    if duration::hours(lifetime_ns) > 12.0 {
        return Err(go("impersonate: max lifetime is 12 hours"));
    }
    let (lifetime_ns, is_static) = if lifetime_ns != 0 {
        (lifetime_ns, true)
    } else {
        (3_600_000_000_000, false)
    };
    let client = Arc::new(old_client(ctx)?);
    let its = Impersonated {
        ctx: ctx.clone(),
        client,
        target: target.to_string(),
        lifetime: format!("{}s", duration::format_f0(duration::seconds(lifetime_ns))),
        scopes: vec![crate::authlib::CLOUD_PLATFORM_SCOPE.to_string()],
    };
    if is_static {
        let tok = its.token()?;
        return Ok(Arc::new(StaticSource(tok)));
    }
    let src: Arc<dyn Source> = Arc::new(ImpersonatedSource(its));
    Ok(Arc::new(oauth2lib::Reuse::new(src, ctx.clock.clone())))
}

/// `oauth2.StaticTokenSource`.
struct StaticSource(Token);

impl Source for StaticSource {
    fn token(&self) -> oauth2lib::O2Result<Token> {
        Ok(self.0.clone())
    }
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
    fn paths() {
        assert_eq!(escaped_path("/a@b.com:x"), "/a@b.com:x");
        assert_eq!(escaped_path("/a b"), "/a%20b");
        assert_eq!(escaped_path("/a!b"), "/a!b");
        assert_eq!(escaped_path("/é"), "/%C3%A9");
    }
}
